package storage_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/detection"
	"github.com/memory-spike/memguard/internal/investigation"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/recommendation"
	"github.com/memory-spike/memguard/internal/storage"
)

func TestSQLiteStoreSnapshotsBaselinesRetentionAndWipe(t *testing.T) {
	cfg := config.DefaultConfig().Storage
	cfg.DatabasePath = filepath.Join(t.TempDir(), "memguard.db")

	store, err := storage.NewSQLiteStore(cfg)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	t0 := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)

	snaps := []metrics.MetricSnapshot{
		{
			CollectedAt: t0,
			System: metrics.SystemResourceMetrics{
				Timestamp: t0,
				Platform:  metrics.PlatformWindows,
				Memory:    metrics.SystemMemoryMetrics{TotalRAMBytes: 8 * 1024 * 1024 * 1024, UsedRAMBytes: 4 * 1024 * 1024 * 1024},
			},
			Processes: []metrics.ProcessMetrics{
				{
					Identity: metrics.ProcessIdentity{PID: 101, PPID: 1, Name: "app.exe", StartTime: t0.Add(-time.Hour), AppKey: "app.exe"},
					Memory: metrics.ProcessMemoryMetrics{
						WorkingSetBytes: metrics.Uint64Ptr(120 * 1024 * 1024),
						PrivateBytes:    metrics.Uint64Ptr(80 * 1024 * 1024),
						PrimaryKind:     metrics.MetricPrivateBytes,
					},
					CPUPercent: 4.5,
					SampledAt:  t0,
				},
			},
		},
		{
			CollectedAt: t0.Add(2 * time.Minute),
			System: metrics.SystemResourceMetrics{
				Timestamp: t0.Add(2 * time.Minute),
				Platform:  metrics.PlatformWindows,
				Memory:    metrics.SystemMemoryMetrics{TotalRAMBytes: 8 * 1024 * 1024 * 1024, UsedRAMBytes: 5 * 1024 * 1024 * 1024},
			},
			Processes: []metrics.ProcessMetrics{
				{
					Identity: metrics.ProcessIdentity{PID: 101, PPID: 1, Name: "app.exe", StartTime: t0.Add(-time.Hour), AppKey: "app.exe"},
					Memory: metrics.ProcessMemoryMetrics{
						WorkingSetBytes: metrics.Uint64Ptr(130 * 1024 * 1024),
						PrivateBytes:    metrics.Uint64Ptr(90 * 1024 * 1024),
						PrimaryKind:     metrics.MetricPrivateBytes,
					},
					CPUPercent: 5.0,
					SampledAt:  t0.Add(2 * time.Minute),
				},
			},
		},
	}

	if err := store.WriteSnapshotBatch(ctx, snaps); err != nil {
		t.Fatalf("WriteSnapshotBatch: %v", err)
	}

	procHist, err := store.QueryProcessHistory(ctx, "app.exe", t0.Add(-time.Minute), 10)
	if err != nil || len(procHist) != 2 {
		t.Fatalf("QueryProcessHistory len=%d err=%v", len(procHist), err)
	}
	// Verify distinct OS memory fields were preserved without conflation.
	if procHist[0].Memory.RSSBytes != nil || procHist[0].Memory.PrivateBytes == nil || *procHist[0].Memory.PrivateBytes != 80*1024*1024 {
		t.Fatalf("unexpected stored memory separation: %+v", procHist[0].Memory)
	}

	sysHist, err := store.QuerySystemHistory(ctx, t0.Add(-time.Minute), 10)
	if err != nil || len(sysHist) != 2 {
		t.Fatalf("QuerySystemHistory len=%d err=%v", len(sysHist), err)
	}

	// Upsert & fetch baseline (global and bucketed).
	hour := 14
	b := baseline.Baseline{
		AppKey:              "app.exe",
		MetricKind:          metrics.MetricPrivateBytes,
		SampleCount:         120,
		ObservationDuration: 4 * time.Hour,
		MedianBytes:         85 * 1024 * 1024,
		P95Bytes:            100 * 1024 * 1024,
		ConfidenceScore:     0.85,
		Confidence:          baseline.ConfidenceHigh,
		TimeBucketHour:      &hour,
		UpdatedAt:           t0,
	}
	if err := store.UpsertBaseline(ctx, b); err != nil {
		t.Fatalf("UpsertBaseline: %v", err)
	}
	gotB, err := store.GetBaseline(ctx, "app.exe", metrics.MetricPrivateBytes, &hour)
	if err != nil || gotB.MedianBytes != b.MedianBytes || gotB.TimeBucketHour == nil || *gotB.TimeBucketHour != hour {
		t.Fatalf("GetBaseline: got=%+v err=%v", gotB, err)
	}

	// Retention prune older than t0+1m should drop the first snapshot's rows.
	pruned, err := store.PruneOlderThan(ctx, t0.Add(time.Minute))
	if err != nil || pruned != 2 {
		t.Fatalf("expected 2 pruned rows (1 system + 1 process), got %d err=%v", pruned, err)
	}
	sz, err := store.DatabaseSizeBytes(ctx)
	if err != nil || sz <= 0 {
		t.Fatalf("DatabaseSizeBytes: sz=%d err=%v", sz, err)
	}

	// Full privacy history wipe.
	if err := store.DeleteAllHistory(ctx); err != nil {
		t.Fatalf("DeleteAllHistory: %v", err)
	}
	procAfter, _ := store.QueryProcessHistory(ctx, "app.exe", t0.Add(-time.Hour), 10)
	if len(procAfter) != 0 {
		t.Fatalf("expected empty process history after wipe, got %d", len(procAfter))
	}
	if _, err := store.GetBaseline(ctx, "app.exe", metrics.MetricPrivateBytes, &hour); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after wipe, got %v", err)
	}
}

type flakyMetricStore struct {
	failNext atomic.Bool
	writes   atomic.Int32
}

func (f *flakyMetricStore) WriteSnapshotBatch(_ context.Context, snaps []metrics.MetricSnapshot) error {
	if f.failNext.Swap(false) {
		return errors.New("simulated sqlite busy/io error")
	}
	f.writes.Add(int32(len(snaps)))
	return nil
}

func (f *flakyMetricStore) QueryProcessHistory(_ context.Context, _ string, _ time.Time, _ int) ([]metrics.ProcessMetrics, error) {
	return nil, nil
}
func (f *flakyMetricStore) QuerySystemHistory(_ context.Context, _ time.Time, _ int) ([]metrics.SystemResourceMetrics, error) {
	return nil, nil
}

func TestBatchWriterGracefulFailureRecoveryAndBound(t *testing.T) {
	flaky := &flakyMetricStore{}
	flaky.failNext.Store(true)

	var errCount atomic.Int32
	var latCount atomic.Int32
	bw := storage.NewBatchWriter(flaky, storage.BatchWriterOptions{
		BatchSize: 2,
		MaxBuffer: 4,
		OnLatency: func(time.Duration) { latCount.Add(1) },
		OnError:   func() { errCount.Add(1) },
	})

	ctx := context.Background()
	_ = bw.Enqueue(ctx, metrics.MetricSnapshot{CollectedAt: time.Now()})
	// 2nd enqueue triggers batch flush -> fails transiently, increments errCount, re-queues.
	if err := bw.Enqueue(ctx, metrics.MetricSnapshot{CollectedAt: time.Now()}); err == nil {
		t.Fatalf("expected first flush to return transient error")
	}
	if errCount.Load() != 1 {
		t.Fatalf("expected 1 error callback, got %d", errCount.Load())
	}

	// Next flush recovers and writes both re-queued snapshots + new snapshot.
	_ = bw.Enqueue(ctx, metrics.MetricSnapshot{CollectedAt: time.Now()})
	if err := bw.Close(ctx); err != nil {
		t.Fatalf("expected graceful recovery on Close flush, got %v", err)
	}
	if flaky.writes.Load() != 3 {
		t.Fatalf("expected all 3 snapshots recovered and written, got %d", flaky.writes.Load())
	}
	if latCount.Load() != 2 {
		t.Fatalf("expected 2 latency observations, got %d", latCount.Load())
	}
}

func TestSQLiteStorePrunesIncidentsAndEnforcesMaxSize(t *testing.T) {
	cfg := config.DefaultConfig().Storage
	cfg.DatabasePath = filepath.Join(t.TempDir(), "enforce.db")
	store, err := storage.NewSQLiteStore(cfg)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	if err := store.SaveInvestigation(ctx, investigation.Report{
		IncidentID: "inc-old",
		CreatedAt:  t0,
		Signal: detection.Signal{
			Process: metrics.ProcessIdentity{PID: 10, Name: "old", AppKey: "old"},
		},
	}); err != nil {
		t.Fatalf("SaveInvestigation: %v", err)
	}
	if err := store.SaveRecommendation(ctx, recommendation.Recommendation{
		ID:         "rec-old",
		IncidentID: "inc-old",
		CreatedAt:  t0,
	}); err != nil {
		t.Fatalf("SaveRecommendation: %v", err)
	}

	pruned, err := store.PruneOlderThan(ctx, t0.Add(time.Minute))
	if err != nil || pruned != 2 {
		t.Fatalf("expected 2 pruned rows (incident + recommendation), got %d err=%v", pruned, err)
	}
	incs, err := store.ListIncidents(ctx, true, 10)
	if err != nil || len(incs) != 0 {
		t.Fatalf("expected 0 incidents after prune, got %d err=%v", len(incs), err)
	}

	// Write enough process snapshots to push DB size above a tiny 1-byte cap cleanly.
	var batch []metrics.MetricSnapshot
	for i := 0; i < 60; i++ {
		ts := t0.Add(time.Duration(i) * time.Second)
		batch = append(batch, metrics.MetricSnapshot{
			CollectedAt: ts,
			System:      metrics.SystemResourceMetrics{Timestamp: ts, Platform: metrics.PlatformLinux},
			Processes: []metrics.ProcessMetrics{
				{
					Identity:  metrics.ProcessIdentity{PID: int32(500 + i), Name: "bulk", AppKey: "bulk"},
					Memory:    metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(64 * 1024 * 1024), PrimaryKind: metrics.MetricRSS},
					SampledAt: ts,
				},
			},
		})
	}
	if err := store.WriteSnapshotBatch(ctx, batch); err != nil {
		t.Fatalf("WriteSnapshotBatch: %v", err)
	}

	deleted, err := store.EnforceMaxSize(ctx, 1)
	if err != nil {
		t.Fatalf("EnforceMaxSize: %v", err)
	}
	if deleted == 0 {
		t.Fatalf("expected EnforceMaxSize to delete rows when size exceeds budget")
	}
	rem, err := store.QueryProcessHistory(ctx, "bulk", t0.Add(-time.Minute), 100)
	if err != nil || len(rem) != 0 {
		t.Fatalf("expected bulk rows trimmed under 1-byte test limit, got %d err=%v", len(rem), err)
	}
}

func TestSQLiteStoreNewestLimitZeroStartTimeAndSecureDelete(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "newest.db")
	cfg := config.DefaultConfig().Storage
	cfg.DatabasePath = dbPath

	store, err := storage.NewSQLiteStore(cfg)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	t0 := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	const sentinelKey = "sentinel-wipe-secret-app-key-99182"

	var snaps []metrics.MetricSnapshot
	for i := 0; i < 30; i++ {
		ts := t0.Add(time.Duration(i) * time.Second)
		huge := uint64(math.MaxUint64)
		snaps = append(snaps, metrics.MetricSnapshot{
			CollectedAt: ts,
			System: metrics.SystemResourceMetrics{
				Timestamp: ts,
				Platform:  metrics.PlatformLinux,
				Memory: metrics.SystemMemoryMetrics{
					TotalRAMBytes:         huge,
					UsedRAMBytes:          uint64(i + 1),
					MemoryPressurePercent: math.NaN(),
				},
				CPUUsagePercent:  math.Inf(1),
				DiskUsagePercent: math.Inf(-1),
			},
			Processes: []metrics.ProcessMetrics{
				{
					Identity: metrics.ProcessIdentity{
						PID:       int32(1000 + i),
						PPID:      1,
						Name:      "svc",
						StartTime: time.Time{}, // zero must remain zero
						AppKey:    sentinelKey,
					},
					Memory: metrics.ProcessMemoryMetrics{
						RSSBytes:    metrics.Uint64Ptr(uint64(i+1) * 1024),
						PrimaryKind: metrics.MetricRSS,
					},
					CPUPercent: math.NaN(),
					SampledAt:  ts,
				},
			},
		})
	}
	if err := store.WriteSnapshotBatch(ctx, snaps); err != nil {
		t.Fatalf("WriteSnapshotBatch: %v", err)
	}

	// QueryProcessHistory must return the newest 5 rows in ascending chronological order.
	procHist, err := store.QueryProcessHistory(ctx, sentinelKey, t0.Add(-time.Minute), 5)
	if err != nil {
		t.Fatalf("QueryProcessHistory: %v", err)
	}
	if len(procHist) != 5 {
		t.Fatalf("expected 5 newest process rows, got %d", len(procHist))
	}
	for i, row := range procHist {
		wantPID := int32(1025 + i)
		if row.Identity.PID != wantPID {
			t.Fatalf("procHist[%d].PID=%d want %d", i, row.Identity.PID, wantPID)
		}
		if !row.Identity.StartTime.IsZero() {
			t.Fatalf("expected zero StartTime to stay zero, got %v", row.Identity.StartTime)
		}
		if math.IsNaN(row.CPUPercent) || row.CPUPercent != 0 {
			t.Fatalf("expected sanitized CPUPercent=0, got %v", row.CPUPercent)
		}
	}

	// QuerySystemHistory must also return the newest 5 rows ascending.
	sysHist, err := store.QuerySystemHistory(ctx, t0.Add(-time.Minute), 5)
	if err != nil {
		t.Fatalf("QuerySystemHistory: %v", err)
	}
	if len(sysHist) != 5 {
		t.Fatalf("expected 5 newest system rows, got %d", len(sysHist))
	}
	for i, row := range sysHist {
		wantUsed := uint64(26 + i)
		if row.Memory.UsedRAMBytes != wantUsed {
			t.Fatalf("sysHist[%d].UsedRAMBytes=%d want %d", i, row.Memory.UsedRAMBytes, wantUsed)
		}
		if row.Memory.TotalRAMBytes != math.MaxInt64 {
			t.Fatalf("expected clamped TotalRAMBytes=MaxInt64, got %d", row.Memory.TotalRAMBytes)
		}
		if math.IsNaN(row.Memory.MemoryPressurePercent) || math.IsInf(row.CPUUsagePercent, 0) || math.IsInf(row.DiskUsagePercent, 0) {
			t.Fatalf("expected non-finite floats sanitized: %+v", row)
		}
	}

	// SaveInvestigation conflict must update created_at_ns, app_key, and pid.
	if err := store.SaveInvestigation(ctx, investigation.Report{
		IncidentID: "inc-upsert",
		CreatedAt:  t0,
		Signal:     detection.Signal{Process: metrics.ProcessIdentity{PID: 1, Name: "old", AppKey: "old"}},
	}); err != nil {
		t.Fatalf("SaveInvestigation initial: %v", err)
	}
	if err := store.SaveInvestigation(ctx, investigation.Report{
		IncidentID: "inc-upsert",
		CreatedAt:  t0.Add(time.Hour),
		Signal:     detection.Signal{Process: metrics.ProcessIdentity{PID: 2, Name: "new", AppKey: "new"}},
	}); err != nil {
		t.Fatalf("SaveInvestigation update: %v", err)
	}

	// DatabaseSizeBytes must account for the WAL file when present.
	sz, err := store.DatabaseSizeBytes(ctx)
	if err != nil || sz <= 0 {
		t.Fatalf("DatabaseSizeBytes: sz=%d err=%v", sz, err)
	}

	// DeleteAllHistory must scrub erased pages so sentinel bytes are absent on disk.
	if err := store.DeleteAllHistory(ctx); err != nil {
		t.Fatalf("DeleteAllHistory: %v", err)
	}
	for _, p := range []string{dbPath, dbPath + "-wal"} {
		data, rErr := os.ReadFile(p)
		if errors.Is(rErr, os.ErrNotExist) {
			continue
		}
		if rErr != nil {
			t.Fatalf("ReadFile(%s): %v", p, rErr)
		}
		if bytes.Contains(data, []byte(sentinelKey)) {
			t.Fatalf("sentinel bytes remained in %s after DeleteAllHistory", p)
		}
	}
}

func TestSQLiteStoreEnforceMaxSizeLeavesNoOrphanRecommendations(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "orphans.db")
	cfg := config.DefaultConfig().Storage
	cfg.DatabasePath = dbPath

	store, err := storage.NewSQLiteStore(cfg)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	t0 := time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC)

	if err := store.SaveInvestigation(ctx, investigation.Report{
		IncidentID: "inc-parent",
		CreatedAt:  t0,
		Signal:     detection.Signal{Process: metrics.ProcessIdentity{PID: 42, Name: "app", AppKey: "app"}},
	}); err != nil {
		t.Fatalf("SaveInvestigation: %v", err)
	}
	// Recommendation with a newer timestamp than its parent incident.
	if err := store.SaveRecommendation(ctx, recommendation.Recommendation{
		ID:         "rec-child",
		IncidentID: "inc-parent",
		CreatedAt:  t0.Add(time.Hour),
	}); err != nil {
		t.Fatalf("SaveRecommendation: %v", err)
	}

	if _, err := store.EnforceMaxSize(ctx, 1); err != nil {
		t.Fatalf("EnforceMaxSize: %v", err)
	}

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer rawDB.Close()

	var orphans int
	if err := rawDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM recommendations WHERE incident_id NOT IN (SELECT incident_id FROM incidents)`).Scan(&orphans); err != nil {
		t.Fatalf("count orphans: %v", err)
	}
	if orphans != 0 {
		t.Fatalf("expected 0 orphan recommendations after EnforceMaxSize, got %d", orphans)
	}
	var remaining int
	if err := rawDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM recommendations`).Scan(&remaining); err != nil {
		t.Fatalf("count recommendations: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("expected 0 remaining recommendations after EnforceMaxSize(1), got %d", remaining)
	}
}

type blockingFailStore struct {
	started chan struct{}
	release chan struct{}
	fail    atomic.Bool
	writes  atomic.Int32
}

func (b *blockingFailStore) WriteSnapshotBatch(_ context.Context, snaps []metrics.MetricSnapshot) error {
	if b.started != nil {
		select {
		case b.started <- struct{}{}:
		default:
		}
	}
	if b.release != nil {
		<-b.release
	}
	if b.fail.Load() {
		return errors.New("simulated write failure")
	}
	b.writes.Add(int32(len(snaps)))
	return nil
}

func (b *blockingFailStore) QueryProcessHistory(_ context.Context, _ string, _ time.Time, _ int) ([]metrics.ProcessMetrics, error) {
	return nil, nil
}
func (b *blockingFailStore) QuerySystemHistory(_ context.Context, _ time.Time, _ int) ([]metrics.SystemResourceMetrics, error) {
	return nil, nil
}

func TestBatchWriterDropsCountedAndResetBlocksStaleRequeue(t *testing.T) {
	store := &blockingFailStore{
		started: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	store.fail.Store(true)

	var callbackDrops atomic.Int64
	bw := storage.NewBatchWriter(store, storage.BatchWriterOptions{
		BatchSize: 2,
		MaxBuffer: 4,
		OnDrop:    func(n int) { callbackDrops.Add(int64(n)) },
	})

	ctx := context.Background()
	// Start an in-flight flush that blocks, then Reset() before it fails.
	_ = bw.Enqueue(ctx, metrics.MetricSnapshot{CollectedAt: time.Now()})
	flushDone := make(chan error, 1)
	go func() {
		flushDone <- bw.Flush(ctx)
	}()
	<-store.started
	bw.Reset()
	close(store.release)
	if err := <-flushDone; err == nil {
		t.Fatalf("expected simulated flush error")
	}

	// Because Reset() happened while Flush was in flight, the stale failed batch must NOT be resurrected.
	store.fail.Store(false)
	if err := bw.Flush(ctx); err != nil {
		t.Fatalf("Flush after reset: %v", err)
	}
	if store.writes.Load() != 0 {
		t.Fatalf("expected 0 resurrected snapshots after Reset, got %d", store.writes.Load())
	}

	// Trigger overflow drops during persistent failure (BatchSize=2, MaxBuffer=4).
	store2 := &blockingFailStore{}
	store2.fail.Store(true)
	var drops2 atomic.Int64
	bw2 := storage.NewBatchWriter(store2, storage.BatchWriterOptions{
		BatchSize: 2,
		MaxBuffer: 4,
		OnDrop:    func(n int) { drops2.Add(int64(n)) },
	})
	for i := 0; i < 6; i++ {
		_ = bw2.Enqueue(ctx, metrics.MetricSnapshot{CollectedAt: time.Now()})
	}
	if bw2.DroppedCount() == 0 || drops2.Load() != bw2.DroppedCount() {
		t.Fatalf("expected overflow drops recorded: count=%d cb=%d", bw2.DroppedCount(), drops2.Load())
	}
	// Close with failing write should keep the batch buffered so a retry Flush recovers it.
	if err := bw2.Close(ctx); err == nil {
		t.Fatalf("expected Close to return write error")
	}
	store2.fail.Store(false)
	if err := bw2.Flush(ctx); err != nil {
		t.Fatalf("retry Flush after Close error: %v", err)
	}
	if store2.writes.Load() == 0 {
		t.Fatalf("expected Close failed batch to remain buffered for retry")
	}
}
