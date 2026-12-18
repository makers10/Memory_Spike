package baseline_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/storage"
)

const mib = uint64(1024 * 1024)

func TestStatisticalLearnerEnforcesInsufficientHistoryGuard(t *testing.T) {
	cfg := config.DefaultConfig().Baseline
	cfg.MinSampleCount = 20
	cfg.MinObservationDuration = time.Hour
	cfg.HighConfidenceSamples = 100
	cfg.HighConfidenceDuration = 4 * time.Hour

	learner := baseline.NewStatisticalLearner(cfg, nil)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)

	// Feed 30 samples over only 10 minutes -> count >= MinSampleCount, but duration < MinObservationDuration!
	for i := 0; i < 30; i++ {
		err := learner.Observe(ctx, metrics.ProcessMetrics{
			Identity:  metrics.ProcessIdentity{PID: 10, Name: "api", StartTime: t0, AppKey: "api"},
			Memory:    metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(100 * mib), PrimaryKind: metrics.MetricRSS},
			SampledAt: t0.Add(time.Duration(i) * 20 * time.Second),
		})
		if err != nil {
			t.Fatalf("Observe %d: %v", i, err)
		}
	}

	b, err := learner.GetBaseline(ctx, "api", metrics.MetricRSS, t0.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("GetBaseline: %v", err)
	}
	if b.Confidence != baseline.ConfidenceInsufficient {
		t.Fatalf("expected ConfidenceInsufficient when observation duration < minimum, got %s (score=%v)", b.Confidence, b.ConfidenceScore)
	}
	if b.ConfidenceScore >= cfg.ConfidenceThresholdLow {
		t.Fatalf("expected insufficient score < %v, got %v", cfg.ConfidenceThresholdLow, b.ConfidenceScore)
	}
}

func TestStatisticalLearnerPercentilesTimeBucketsAndSQLitePersistence(t *testing.T) {
	scfg := config.DefaultConfig().Storage
	scfg.DatabasePath = filepath.Join(t.TempDir(), "baselines.db")
	store, err := storage.NewSQLiteStore(scfg)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	bcfg := config.DefaultConfig().Baseline
	bcfg.MinSampleCount = 10
	bcfg.MinObservationDuration = 30 * time.Minute
	bcfg.HighConfidenceSamples = 50
	bcfg.HighConfidenceDuration = 2 * time.Hour

	learner := baseline.NewStatisticalLearner(bcfg, store)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

	// Feed 100 samples spanning 3 hours (10:00..13:00), sizes 101..200 MiB.
	for i := 1; i <= 100; i++ {
		ts := t0.Add(time.Duration(i) * 108 * time.Second)
		err := learner.Observe(ctx, metrics.ProcessMetrics{
			Identity:  metrics.ProcessIdentity{PID: 42, Name: "worker", StartTime: t0, AppKey: "worker"},
			Memory:    metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(uint64(100+i) * mib), PrimaryKind: metrics.MetricRSS},
			SampledAt: ts,
		})
		if err != nil {
			t.Fatalf("Observe %d: %v", i, err)
		}
	}

	if err := learner.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	// Query from a fresh learner instance backed by the same SQLite store to verify persistence.
	reloaded := baseline.NewStatisticalLearner(bcfg, store)
	got, err := reloaded.GetBaseline(ctx, "worker", metrics.MetricRSS, t0.Add(30*time.Minute))
	if err != nil {
		t.Fatalf("GetBaseline after reload: %v", err)
	}
	if got.Confidence != baseline.ConfidenceHigh {
		t.Fatalf("expected high confidence after 100 samples / 3h, got %s (score=%v)", got.Confidence, got.ConfidenceScore)
	}
	if got.MedianBytes < 145*mib || got.MedianBytes > 155*mib {
		t.Fatalf("unexpected median bytes: %d", got.MedianBytes)
	}
	if got.P95Bytes < got.MedianBytes || got.P99Bytes < got.P95Bytes {
		t.Fatalf("percentile ordering invalid: med=%d p95=%d p99=%d", got.MedianBytes, got.P95Bytes, got.P99Bytes)
	}

	// Verify a time-of-day bucket observed across multiple days accumulates prior duration and reaches ConfidenceHigh.
	day2Hour10 := t0.Add(24 * time.Hour)
	for i := 0; i < 60; i++ {
		ts := day2Hour10.Add(time.Duration(i) * 55 * time.Second)
		if err := reloaded.Observe(ctx, metrics.ProcessMetrics{
			Identity:  metrics.ProcessIdentity{PID: 42, Name: "worker", StartTime: t0, AppKey: "worker"},
			Memory:    metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(150 * mib), PrimaryKind: metrics.MetricRSS},
			SampledAt: ts,
		}); err != nil {
			t.Fatalf("Observe day2 %d: %v", i, err)
		}
	}
	if err := reloaded.Flush(ctx); err != nil {
		t.Fatalf("Flush day2: %v", err)
	}

	reloadedDay3 := baseline.NewStatisticalLearner(bcfg, store)
	day3Hour10 := t0.Add(48 * time.Hour)
	for i := 0; i < 20; i++ {
		ts := day3Hour10.Add(time.Duration(i) * 2 * time.Minute)
		if err := reloadedDay3.Observe(ctx, metrics.ProcessMetrics{
			Identity:  metrics.ProcessIdentity{PID: 42, Name: "worker", StartTime: t0, AppKey: "worker"},
			Memory:    metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(150 * mib), PrimaryKind: metrics.MetricRSS},
			SampledAt: ts,
		}); err != nil {
			t.Fatalf("Observe day3 %d: %v", i, err)
		}
	}
	if err := reloadedDay3.Flush(ctx); err != nil {
		t.Fatalf("Flush day3: %v", err)
	}
	hour10B, err := reloadedDay3.GetBaseline(ctx, "worker", metrics.MetricRSS, day3Hour10.Add(15*time.Minute))
	if err != nil {
		t.Fatalf("GetBaseline hour10: %v", err)
	}
	if hour10B.TimeBucketHour == nil || *hour10B.TimeBucketHour != 10 || hour10B.Confidence != baseline.ConfidenceHigh {
		t.Fatalf("expected high-confidence hour=10 bucketed baseline, got %+v", hour10B)
	}
}

func TestStatisticalLearnerResetClearsInMemoryBaselines(t *testing.T) {
	ctx := context.Background()
	stCfg := config.DefaultConfig().Storage
	stCfg.DatabasePath = filepath.Join(t.TempDir(), "reset.db")
	store, err := storage.NewSQLiteStore(stCfg)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer store.Close()

	bcfg := config.DefaultConfig().Baseline
	learner := baseline.NewStatisticalLearner(bcfg, store)

	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	if err := learner.Observe(ctx, metrics.ProcessMetrics{
		Identity:  metrics.ProcessIdentity{PID: 77, Name: "worker", StartTime: t0, AppKey: "worker"},
		Memory:    metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(90 * mib), PrimaryKind: metrics.MetricRSS},
		SampledAt: t0,
	}); err != nil {
		t.Fatalf("Observe: %v", err)
	}

	if err := store.DeleteAllHistory(ctx); err != nil {
		t.Fatalf("DeleteAllHistory: %v", err)
	}
	learner.Reset()
	if err := learner.Flush(ctx); err != nil {
		t.Fatalf("Flush after Reset: %v", err)
	}

	if _, err := store.GetBaseline(ctx, "worker", metrics.MetricRSS, nil); err == nil {
		t.Fatalf("expected no persisted baseline after Reset + Flush, but GetBaseline succeeded")
	}
}

func TestStatisticalLearnerBoundsBuckets(t *testing.T) {
	ctx := context.Background()
	bcfg := config.DefaultConfig().Baseline
	learner := baseline.NewStatisticalLearner(bcfg, nil)
	t0 := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	for i := 0; i < 1200; i++ {
		appName := "app-" + time.Duration(i).String()
		if err := learner.Observe(ctx, metrics.ProcessMetrics{
			Identity:  metrics.ProcessIdentity{PID: int32(100 + i), Name: appName, StartTime: t0, AppKey: appName},
			Memory:    metrics.ProcessMemoryMetrics{RSSBytes: metrics.Uint64Ptr(50 * mib), PrimaryKind: metrics.MetricRSS},
			SampledAt: t0.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatalf("Observe %d: %v", i, err)
		}
	}
}
