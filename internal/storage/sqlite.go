package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/memory-spike/memguard/internal/baseline"
	"github.com/memory-spike/memguard/internal/config"
	"github.com/memory-spike/memguard/internal/fssec"
	"github.com/memory-spike/memguard/internal/investigation"
	"github.com/memory-spike/memguard/internal/metrics"
	"github.com/memory-spike/memguard/internal/recommendation"
	"github.com/memory-spike/memguard/migrations"
)

const globalBucketSentinel = -1

// SQLiteStore implements Store backed by an embedded pure-Go SQLite database.
type SQLiteStore struct {
	db     *sql.DB
	readDB *sql.DB
	dbPath string
}

// NewSQLiteStore opens/creates a local SQLite database with restrictive permissions,
// WAL journaling, and embedded schema migrations.
func NewSQLiteStore(cfg config.StorageConfig) (*SQLiteStore, error) {
	if cfg.Driver != "" && cfg.Driver != "sqlite" {
		return nil, fmt.Errorf("unsupported storage driver %q", cfg.Driver)
	}
	if cfg.DatabasePath == "" {
		return nil, errors.New("database_path must be non-empty")
	}

	isMemory := cfg.DatabasePath == ":memory:" || strings.HasPrefix(cfg.DatabasePath, "file::memory:")
	if !isMemory {
		dir := filepath.Dir(cfg.DatabasePath)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create db directory %q: %w", dir, err)
		}
	}

	db, err := sql.Open("sqlite", cfg.DatabasePath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", cfg.DatabasePath, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	store := &SQLiteStore{db: db, readDB: db, dbPath: cfg.DatabasePath}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := store.configurePragmas(ctx, !isMemory); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := store.runMigrations(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if !isMemory {
		chmodSQLiteFiles(cfg.DatabasePath)
		if rdb, rErr := sql.Open("sqlite", cfg.DatabasePath); rErr == nil {
			rdb.SetMaxOpenConns(1)
			rdb.SetMaxIdleConns(1)
			if _, pErr := rdb.ExecContext(ctx, "PRAGMA busy_timeout = 5000; PRAGMA query_only = ON;"); pErr == nil {
				store.readDB = rdb
			} else {
				_ = rdb.Close()
			}
		}
	}
	return store, nil
}

func (s *SQLiteStore) configurePragmas(ctx context.Context, enableWAL bool) error {
	pragmas := []string{
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA secure_delete = ON;",
	}
	if enableWAL {
		pragmas = append([]string{"PRAGMA journal_mode = WAL;"}, pragmas...)
	}
	for _, p := range pragmas {
		if _, err := s.db.ExecContext(ctx, p); err != nil {
			return fmt.Errorf("sqlite pragma %q: %w", p, err)
		}
	}
	return nil
}

func (s *SQLiteStore) runMigrations(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			applied_at_ns INTEGER NOT NULL
		);
	`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	entries, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		return fmt.Errorf("glob migrations: %w", err)
	}
	sort.Strings(entries)

	for _, name := range entries {
		var count int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, name).Scan(&count); err != nil {
			return fmt.Errorf("check migration %s: %w", name, err)
		}
		if count > 0 {
			continue
		}
		raw, err := migrations.FS.ReadFile(name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", name, err)
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, string(raw)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("apply migration %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at_ns) VALUES (?, ?)`, name, time.Now().UTC().UnixNano()); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %s: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %s: %w", name, err)
		}
	}
	return nil
}

// WriteSnapshotBatch persists a batch of system and process snapshots in a single transaction.
func (s *SQLiteStore) WriteSnapshotBatch(ctx context.Context, snapshots []metrics.MetricSnapshot) error {
	if len(snapshots) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin batch tx: %w", err)
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	sysStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO system_metrics (
			collected_at_ns, platform, total_ram_bytes, used_ram_bytes, available_ram_bytes,
			cached_bytes, swap_total_bytes, swap_used_bytes, swap_free_bytes,
			memory_pressure_pct, cpu_usage_pct, disk_total_bytes, disk_used_bytes, disk_usage_pct
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return fmt.Errorf("prepare system_metrics insert: %w", err)
	}
	defer sysStmt.Close()

	procStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO process_metrics (
			sampled_at_ns, pid, ppid, name, start_time_ns, app_key, primary_kind,
			rss_bytes, vms_bytes, working_set_bytes, private_bytes, shared_bytes, swap_bytes,
			cpu_percent, is_self
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return fmt.Errorf("prepare process_metrics insert: %w", err)
	}
	defer procStmt.Close()

	for _, snap := range snapshots {
		ts := snap.System.Timestamp
		if ts.IsZero() {
			ts = snap.CollectedAt
		}
		if _, err := sysStmt.ExecContext(ctx,
			ts.UTC().UnixNano(),
			string(snap.System.Platform),
			clampUint64ToInt64(snap.System.Memory.TotalRAMBytes),
			clampUint64ToInt64(snap.System.Memory.UsedRAMBytes),
			clampUint64ToInt64(snap.System.Memory.AvailableRAMBytes),
			clampUint64ToInt64(snap.System.Memory.CachedBytes),
			clampUint64ToInt64(snap.System.Memory.SwapTotalBytes),
			clampUint64ToInt64(snap.System.Memory.SwapUsedBytes),
			clampUint64ToInt64(snap.System.Memory.SwapFreeBytes),
			sanitizeFloat(snap.System.Memory.MemoryPressurePercent),
			sanitizeFloat(snap.System.CPUUsagePercent),
			clampUint64ToInt64(snap.System.DiskTotalBytes),
			clampUint64ToInt64(snap.System.DiskUsedBytes),
			sanitizeFloat(snap.System.DiskUsagePercent),
		); err != nil {
			return fmt.Errorf("insert system_metrics: %w", err)
		}

		for _, p := range snap.Processes {
			pTS := p.SampledAt
			if pTS.IsZero() {
				pTS = ts
			}
			isSelf := 0
			if p.IsSelf {
				isSelf = 1
			}
			var startNs int64
			if !p.Identity.StartTime.IsZero() {
				startNs = p.Identity.StartTime.UTC().UnixNano()
			}
			if _, err := procStmt.ExecContext(ctx,
				pTS.UTC().UnixNano(),
				p.Identity.PID,
				p.Identity.PPID,
				p.Identity.Name,
				startNs,
				p.Identity.AppKey,
				string(p.Memory.PrimaryKind),
				nullUint64(p.Memory.RSSBytes),
				nullUint64(p.Memory.VMSBytes),
				nullUint64(p.Memory.WorkingSetBytes),
				nullUint64(p.Memory.PrivateBytes),
				nullUint64(p.Memory.SharedBytes),
				nullUint64(p.Memory.SwapBytes),
				sanitizeFloat(p.CPUPercent),
				isSelf,
			); err != nil {
				return fmt.Errorf("insert process_metrics: %w", err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit batch tx: %w", err)
	}
	tx = nil
	if !s.isMemory() {
		chmodSQLiteFiles(s.dbPath)
	}
	return nil
}

// QueryProcessHistory returns the most recent limit process metric rows for an appKey
// since the given time, ordered chronologically (oldest-to-newest).
func (s *SQLiteStore) QueryProcessHistory(ctx context.Context, appKey string, since time.Time, limit int) ([]metrics.ProcessMetrics, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT sampled_at_ns, pid, ppid, name, start_time_ns, app_key, primary_kind,
		       rss_bytes, vms_bytes, working_set_bytes, private_bytes, shared_bytes, swap_bytes,
		       cpu_percent, is_self
		FROM process_metrics
		WHERE app_key = ? AND sampled_at_ns >= ?
		ORDER BY sampled_at_ns DESC, rowid DESC
		LIMIT ?
	`, appKey, since.UTC().UnixNano(), limit)
	if err != nil {
		return nil, fmt.Errorf("query process_metrics: %w", err)
	}
	defer rows.Close()

	var out []metrics.ProcessMetrics
	for rows.Next() {
		var sampledNs, startNs int64
		var pid, ppid int32
		var name, key, primaryKind string
		var rss, vms, ws, priv, shared, swap sql.NullInt64
		var cpuPct float64
		var isSelf int
		if err := rows.Scan(
			&sampledNs, &pid, &ppid, &name, &startNs, &key, &primaryKind,
			&rss, &vms, &ws, &priv, &shared, &swap, &cpuPct, &isSelf,
		); err != nil {
			return nil, fmt.Errorf("scan process_metrics: %w", err)
		}
		var startTime time.Time
		if startNs != 0 {
			startTime = time.Unix(0, startNs).UTC()
		}
		out = append(out, metrics.ProcessMetrics{
			Identity: metrics.ProcessIdentity{
				PID:       pid,
				PPID:      ppid,
				Name:      name,
				StartTime: startTime,
				AppKey:    key,
			},
			Memory: metrics.ProcessMemoryMetrics{
				RSSBytes:        ptrUint64(rss),
				VMSBytes:        ptrUint64(vms),
				WorkingSetBytes: ptrUint64(ws),
				PrivateBytes:    ptrUint64(priv),
				SharedBytes:     ptrUint64(shared),
				SwapBytes:       ptrUint64(swap),
				PrimaryKind:     metrics.MemoryMetricKind(primaryKind),
			},
			CPUPercent: cpuPct,
			SampledAt:  time.Unix(0, sampledNs).UTC(),
			IsSelf:     isSelf != 0,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// QuerySystemHistory returns the most recent limit system-wide metric rows
// since the given time, ordered chronologically (oldest-to-newest).
func (s *SQLiteStore) QuerySystemHistory(ctx context.Context, since time.Time, limit int) ([]metrics.SystemResourceMetrics, error) {
	if limit <= 0 {
		limit = 1000
	}
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT collected_at_ns, platform, total_ram_bytes, used_ram_bytes, available_ram_bytes,
		       cached_bytes, swap_total_bytes, swap_used_bytes, swap_free_bytes,
		       memory_pressure_pct, cpu_usage_pct, disk_total_bytes, disk_used_bytes, disk_usage_pct
		FROM system_metrics
		WHERE collected_at_ns >= ?
		ORDER BY collected_at_ns DESC, rowid DESC
		LIMIT ?
	`, since.UTC().UnixNano(), limit)
	if err != nil {
		return nil, fmt.Errorf("query system_metrics: %w", err)
	}
	defer rows.Close()

	var out []metrics.SystemResourceMetrics
	for rows.Next() {
		var tsNs int64
		var plat string
		var totalRAM, usedRAM, availRAM, cached int64
		var swapTotal, swapUsed, swapFree int64
		var memPressure, cpuPct, diskPct float64
		var diskTotal, diskUsed int64
		if err := rows.Scan(
			&tsNs, &plat, &totalRAM, &usedRAM, &availRAM,
			&cached, &swapTotal, &swapUsed, &swapFree,
			&memPressure, &cpuPct, &diskTotal, &diskUsed, &diskPct,
		); err != nil {
			return nil, fmt.Errorf("scan system_metrics: %w", err)
		}
		out = append(out, metrics.SystemResourceMetrics{
			Timestamp: time.Unix(0, tsNs).UTC(),
			Platform:  metrics.PlatformKind(plat),
			Memory: metrics.SystemMemoryMetrics{
				TotalRAMBytes:         uint64(totalRAM),
				UsedRAMBytes:          uint64(usedRAM),
				AvailableRAMBytes:     uint64(availRAM),
				CachedBytes:           uint64(cached),
				SwapTotalBytes:        uint64(swapTotal),
				SwapUsedBytes:         uint64(swapUsed),
				SwapFreeBytes:         uint64(swapFree),
				MemoryPressurePercent: memPressure,
			},
			CPUUsagePercent:  cpuPct,
			DiskTotalBytes:   uint64(diskTotal),
			DiskUsedBytes:    uint64(diskUsed),
			DiskUsagePercent: diskPct,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// UpsertBaseline saves or updates a learned baseline for an app/metric/hour-bucket.
func (s *SQLiteStore) UpsertBaseline(ctx context.Context, b baseline.Baseline) error {
	bucket := globalBucketSentinel
	if b.TimeBucketHour != nil {
		bucket = *b.TimeBucketHour
	}
	updated := b.UpdatedAt
	if updated.IsZero() {
		updated = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO baselines (
			app_key, metric_kind, bucket_hour, sample_count, observation_duration_ns,
			median_bytes, p75_bytes, p90_bytes, p95_bytes, p99_bytes,
			mean_bytes, std_dev_bytes, confidence_score, confidence, updated_at_ns
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(app_key, metric_kind, bucket_hour) DO UPDATE SET
			sample_count = excluded.sample_count,
			observation_duration_ns = excluded.observation_duration_ns,
			median_bytes = excluded.median_bytes,
			p75_bytes = excluded.p75_bytes,
			p90_bytes = excluded.p90_bytes,
			p95_bytes = excluded.p95_bytes,
			p99_bytes = excluded.p99_bytes,
			mean_bytes = excluded.mean_bytes,
			std_dev_bytes = excluded.std_dev_bytes,
			confidence_score = excluded.confidence_score,
			confidence = excluded.confidence,
			updated_at_ns = excluded.updated_at_ns
	`,
		b.AppKey, string(b.MetricKind), bucket, b.SampleCount, int64(b.ObservationDuration),
		clampUint64ToInt64(b.MedianBytes), clampUint64ToInt64(b.P75Bytes), clampUint64ToInt64(b.P90Bytes), clampUint64ToInt64(b.P95Bytes), clampUint64ToInt64(b.P99Bytes),
		sanitizeFloat(b.MeanBytes), sanitizeFloat(b.StdDevBytes), sanitizeFloat(b.ConfidenceScore), string(b.Confidence), updated.UTC().UnixNano(),
	)
	if err != nil {
		return fmt.Errorf("upsert baseline: %w", err)
	}
	return nil
}

// GetBaseline retrieves a persisted baseline or ErrNotFound.
func (s *SQLiteStore) GetBaseline(ctx context.Context, appKey string, kind metrics.MemoryMetricKind, bucketHour *int) (baseline.Baseline, error) {
	bucket := globalBucketSentinel
	if bucketHour != nil {
		bucket = *bucketHour
	}
	var b baseline.Baseline
	var kindStr, confStr string
	var obsNs, med, p75, p90, p95, p99, updatedNs int64
	err := s.readDB.QueryRowContext(ctx, `
		SELECT app_key, metric_kind, sample_count, observation_duration_ns,
		       median_bytes, p75_bytes, p90_bytes, p95_bytes, p99_bytes,
		       mean_bytes, std_dev_bytes, confidence_score, confidence, updated_at_ns
		FROM baselines
		WHERE app_key = ? AND metric_kind = ? AND bucket_hour = ?
	`, appKey, string(kind), bucket).Scan(
		&b.AppKey, &kindStr, &b.SampleCount, &obsNs,
		&med, &p75, &p90, &p95, &p99,
		&b.MeanBytes, &b.StdDevBytes, &b.ConfidenceScore, &confStr, &updatedNs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return baseline.Baseline{}, ErrNotFound
	}
	if err != nil {
		return baseline.Baseline{}, fmt.Errorf("get baseline: %w", err)
	}
	b.MetricKind = metrics.MemoryMetricKind(kindStr)
	b.ObservationDuration = time.Duration(obsNs)
	b.MedianBytes = uint64(med)
	b.P75Bytes = uint64(p75)
	b.P90Bytes = uint64(p90)
	b.P95Bytes = uint64(p95)
	b.P99Bytes = uint64(p99)
	b.Confidence = baseline.ConfidenceLevel(confStr)
	b.UpdatedAt = time.Unix(0, updatedNs).UTC()
	if bucket != globalBucketSentinel {
		h := bucket
		b.TimeBucketHour = &h
	}
	return b, nil
}

// SaveInvestigation persists an investigation report JSON record.
func (s *SQLiteStore) SaveInvestigation(ctx context.Context, report investigation.Report) error {
	raw, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("marshal investigation: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO incidents (incident_id, created_at_ns, app_key, pid, report_json)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(incident_id) DO UPDATE SET
			created_at_ns = excluded.created_at_ns,
			app_key = excluded.app_key,
			pid = excluded.pid,
			report_json = excluded.report_json
	`, report.IncidentID, report.CreatedAt.UTC().UnixNano(), report.Signal.Process.AppKey, report.Signal.Process.PID, string(raw))
	if err != nil {
		return fmt.Errorf("save investigation: %w", err)
	}
	return nil
}

// SaveRecommendation persists a recommendation record linked to an incident.
func (s *SQLiteStore) SaveRecommendation(ctx context.Context, rec recommendation.Recommendation) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal recommendation: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO recommendations (id, incident_id, created_at_ns, rec_json)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET rec_json = excluded.rec_json
	`, rec.ID, rec.IncidentID, rec.CreatedAt.UTC().UnixNano(), string(raw))
	if err != nil {
		return fmt.Errorf("save recommendation: %w", err)
	}
	return nil
}

// MarkDismissed marks an incident as dismissed by the user.
func (s *SQLiteStore) MarkDismissed(ctx context.Context, incidentID string, reason string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE incidents SET dismissed = 1, dismiss_reason = ?, dismissed_at_ns = ?
		WHERE incident_id = ?
	`, reason, at.UTC().UnixNano(), incidentID)
	if err != nil {
		return fmt.Errorf("dismiss incident: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("dismiss incident rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListIncidents returns recent stored investigations, optionally including dismissed ones.
func (s *SQLiteStore) ListIncidents(ctx context.Context, includeDismissed bool, limit int) ([]investigation.Report, error) {
	if limit <= 0 {
		limit = 100
	}
	query := `SELECT report_json FROM incidents`
	if !includeDismissed {
		query += ` WHERE dismissed = 0`
	}
	query += ` ORDER BY created_at_ns DESC LIMIT ?`

	rows, err := s.readDB.QueryContext(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("list incidents: %w", err)
	}
	defer rows.Close()

	var out []investigation.Report
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan incident: %w", err)
		}
		var rep investigation.Report
		if err := json.Unmarshal([]byte(raw), &rep); err != nil {
			return nil, fmt.Errorf("unmarshal incident: %w", err)
		}
		out = append(out, rep)
	}
	return out, rows.Err()
}

// PruneOlderThan removes metric rows older than cutoff to keep storage bounded.
func (s *SQLiteStore) PruneOlderThan(ctx context.Context, cutoff time.Time) (int64, error) {
	cutoffNs := cutoff.UTC().UnixNano()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin prune tx: %w", err)
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	res1, err := tx.ExecContext(ctx, `DELETE FROM process_metrics WHERE sampled_at_ns < ?`, cutoffNs)
	if err != nil {
		return 0, fmt.Errorf("prune process_metrics: %w", err)
	}
	res2, err := tx.ExecContext(ctx, `DELETE FROM system_metrics WHERE collected_at_ns < ?`, cutoffNs)
	if err != nil {
		return 0, fmt.Errorf("prune system_metrics: %w", err)
	}
	res3, err := tx.ExecContext(ctx, `DELETE FROM recommendations WHERE created_at_ns < ? OR incident_id IN (SELECT incident_id FROM incidents WHERE created_at_ns < ?)`, cutoffNs, cutoffNs)
	if err != nil {
		return 0, fmt.Errorf("prune recommendations: %w", err)
	}
	res4, err := tx.ExecContext(ctx, `DELETE FROM incidents WHERE created_at_ns < ?`, cutoffNs)
	if err != nil {
		return 0, fmt.Errorf("prune incidents: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit prune tx: %w", err)
	}
	tx = nil

	n1, err := res1.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("prune process_metrics rows: %w", err)
	}
	n2, err := res2.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("prune system_metrics rows: %w", err)
	}
	n3, err := res3.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("prune recommendations rows: %w", err)
	}
	n4, err := res4.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("prune incidents rows: %w", err)
	}
	return n1 + n2 + n3 + n4, nil
}

// EnforceMaxSize trims oldest metric and incident batches when database size exceeds maxBytes.
// Child recommendations are removed alongside parent incidents to avoid orphan rows, and
// compaction (VACUUM + WAL checkpoint) runs once after trimming instead of every pass.
func (s *SQLiteStore) EnforceMaxSize(ctx context.Context, maxBytes int64) (int64, error) {
	if maxBytes <= 0 {
		return 0, nil
	}
	var totalDeleted int64
	for pass := 0; pass < 10; pass++ {
		var sz int64
		var err error
		if pass == 0 {
			sz, err = s.DatabaseSizeBytes(ctx)
		} else {
			sz, err = s.liveDatabaseSizeBytes(ctx)
		}
		if err != nil {
			return totalDeleted, err
		}
		if sz <= maxBytes {
			break
		}
		var passDeleted int64
		for _, stmt := range []string{
			`DELETE FROM process_metrics WHERE rowid IN (SELECT rowid FROM process_metrics ORDER BY sampled_at_ns ASC LIMIT 1000)`,
			`DELETE FROM system_metrics WHERE rowid IN (SELECT rowid FROM system_metrics ORDER BY collected_at_ns ASC LIMIT 400)`,
			`DELETE FROM recommendations WHERE incident_id IN (SELECT incident_id FROM incidents ORDER BY created_at_ns ASC LIMIT 200)`,
			`DELETE FROM incidents WHERE rowid IN (SELECT rowid FROM incidents ORDER BY created_at_ns ASC LIMIT 200)`,
			`DELETE FROM recommendations WHERE rowid IN (SELECT rowid FROM recommendations ORDER BY created_at_ns ASC LIMIT 200)`,
		} {
			res, err := s.db.ExecContext(ctx, stmt)
			if err != nil {
				return totalDeleted, fmt.Errorf("enforce max size prune: %w", err)
			}
			n, rErr := res.RowsAffected()
			if rErr != nil {
				return totalDeleted, fmt.Errorf("enforce max size rows affected: %w", rErr)
			}
			passDeleted += n
		}
		totalDeleted += passDeleted
		if passDeleted == 0 {
			// Fall back to trimming oldest baselines only after telemetry/incident tables are empty.
			res, err := s.db.ExecContext(ctx, `DELETE FROM baselines WHERE rowid IN (SELECT rowid FROM baselines ORDER BY updated_at_ns ASC LIMIT 100)`)
			if err != nil {
				return totalDeleted, fmt.Errorf("enforce max size prune baselines: %w", err)
			}
			n, rErr := res.RowsAffected()
			if rErr != nil {
				return totalDeleted, fmt.Errorf("enforce max size baseline rows affected: %w", rErr)
			}
			if n == 0 {
				break
			}
			totalDeleted += n
		}
	}
	if totalDeleted > 0 {
		if _, err := s.db.ExecContext(ctx, `VACUUM;`); err != nil {
			return totalDeleted, fmt.Errorf("vacuum after size enforcement: %w", err)
		}
		if !s.isMemory() {
			if _, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE);`); err != nil {
				return totalDeleted, fmt.Errorf("wal checkpoint after size enforcement: %w", err)
			}
			chmodSQLiteFiles(s.dbPath)
		}
	}
	return totalDeleted, nil
}

func (s *SQLiteStore) liveDatabaseSizeBytes(ctx context.Context) (int64, error) {
	var pageCount, freelistCount, pageSize int64
	if err := s.db.QueryRowContext(ctx, `PRAGMA page_count;`).Scan(&pageCount); err != nil {
		return 0, fmt.Errorf("query page_count: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA freelist_count;`).Scan(&freelistCount); err != nil {
		return 0, fmt.Errorf("query freelist_count: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA page_size;`).Scan(&pageSize); err != nil {
		return 0, fmt.Errorf("query page_size: %w", err)
	}
	livePages := pageCount - freelistCount
	if livePages < 0 {
		livePages = 0
	}
	return livePages * pageSize, nil
}

// DeleteAllHistory removes all stored metric history, baselines, and incident records,
// then compacts and truncates the WAL so erased pages are not retained on disk.
func (s *SQLiteStore) DeleteAllHistory(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete-all tx: %w", err)
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()

	for _, tbl := range []string{"process_metrics", "system_metrics", "baselines", "recommendations", "incidents"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+tbl); err != nil {
			return fmt.Errorf("clear %s: %w", tbl, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete-all tx: %w", err)
	}
	tx = nil
	if _, err := s.db.ExecContext(ctx, `VACUUM;`); err != nil {
		return fmt.Errorf("vacuum after delete-all: %w", err)
	}
	if !s.isMemory() {
		if _, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE);`); err != nil {
			return fmt.Errorf("wal checkpoint after delete-all: %w", err)
		}
		chmodSQLiteFiles(s.dbPath)
	}
	return nil
}

// DatabaseSizeBytes returns the current SQLite database size in bytes (including WAL file if present).
func (s *SQLiteStore) DatabaseSizeBytes(ctx context.Context) (int64, error) {
	var pageCount, pageSize int64
	if err := s.db.QueryRowContext(ctx, `PRAGMA page_count;`).Scan(&pageCount); err != nil {
		return 0, fmt.Errorf("query page_count: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA page_size;`).Scan(&pageSize); err != nil {
		return 0, fmt.Errorf("query page_size: %w", err)
	}
	total := pageCount * pageSize
	if !s.isMemory() {
		if info, err := os.Stat(s.dbPath + "-wal"); err == nil {
			total += info.Size()
		}
	}
	return total, nil
}

// Close closes the underlying SQLite connection cleanly.
func (s *SQLiteStore) Close() error {
	var firstErr error
	if s.readDB != nil && s.readDB != s.db {
		if err := s.readDB.Close(); err != nil {
			firstErr = err
		}
	}
	if s.db != nil {
		if err := s.db.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *SQLiteStore) isMemory() bool {
	return s.dbPath == ":memory:" || strings.HasPrefix(s.dbPath, "file::memory:")
}

func chmodSQLiteFiles(dbPath string) {
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		_ = fssec.RestrictOwnerOnly(p)
	}
}

func clampUint64ToInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

func sanitizeFloat(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}

func nullUint64(p *uint64) sql.NullInt64 {
	if p == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: clampUint64ToInt64(*p), Valid: true}
}

func ptrUint64(v sql.NullInt64) *uint64 {
	if !v.Valid {
		return nil
	}
	u := uint64(v.Int64)
	return &u
}
