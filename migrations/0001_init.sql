-- 0001_init.sql: Initial local SQLite schema for Memory_Spike (MemGuard).
-- Preserves separate OS memory accounting metrics without conflation.

CREATE TABLE IF NOT EXISTS system_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    collected_at_ns INTEGER NOT NULL,
    platform TEXT NOT NULL,
    total_ram_bytes INTEGER NOT NULL,
    used_ram_bytes INTEGER NOT NULL,
    available_ram_bytes INTEGER NOT NULL,
    cached_bytes INTEGER NOT NULL,
    swap_total_bytes INTEGER NOT NULL,
    swap_used_bytes INTEGER NOT NULL,
    swap_free_bytes INTEGER NOT NULL,
    memory_pressure_pct REAL NOT NULL,
    cpu_usage_pct REAL NOT NULL,
    disk_total_bytes INTEGER NOT NULL,
    disk_used_bytes INTEGER NOT NULL,
    disk_usage_pct REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_system_metrics_time
    ON system_metrics (collected_at_ns);

CREATE TABLE IF NOT EXISTS process_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sampled_at_ns INTEGER NOT NULL,
    pid INTEGER NOT NULL,
    ppid INTEGER NOT NULL,
    name TEXT NOT NULL,
    start_time_ns INTEGER NOT NULL,
    app_key TEXT NOT NULL,
    primary_kind TEXT NOT NULL,
    rss_bytes INTEGER,
    vms_bytes INTEGER,
    working_set_bytes INTEGER,
    private_bytes INTEGER,
    shared_bytes INTEGER,
    swap_bytes INTEGER,
    cpu_percent REAL NOT NULL,
    is_self INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_process_metrics_app_time
    ON process_metrics (app_key, sampled_at_ns);

CREATE INDEX IF NOT EXISTS idx_process_metrics_time
    ON process_metrics (sampled_at_ns);

CREATE TABLE IF NOT EXISTS baselines (
    app_key TEXT NOT NULL,
    metric_kind TEXT NOT NULL,
    bucket_hour INTEGER NOT NULL,
    sample_count INTEGER NOT NULL,
    observation_duration_ns INTEGER NOT NULL,
    median_bytes INTEGER NOT NULL,
    p75_bytes INTEGER NOT NULL,
    p90_bytes INTEGER NOT NULL,
    p95_bytes INTEGER NOT NULL,
    p99_bytes INTEGER NOT NULL,
    mean_bytes REAL NOT NULL,
    std_dev_bytes REAL NOT NULL,
    confidence_score REAL NOT NULL,
    confidence TEXT NOT NULL,
    updated_at_ns INTEGER NOT NULL,
    PRIMARY KEY (app_key, metric_kind, bucket_hour)
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    created_at_ns INTEGER NOT NULL,
    app_key TEXT NOT NULL,
    pid INTEGER NOT NULL,
    report_json TEXT NOT NULL,
    dismissed INTEGER NOT NULL DEFAULT 0,
    dismiss_reason TEXT,
    dismissed_at_ns INTEGER
);

CREATE INDEX IF NOT EXISTS idx_incidents_created
    ON incidents (created_at_ns DESC);

CREATE TABLE IF NOT EXISTS recommendations (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    created_at_ns INTEGER NOT NULL,
    rec_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_recommendations_incident
    ON recommendations (incident_id);
