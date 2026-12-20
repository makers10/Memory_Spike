# Database Migrations

Embedded forward-only SQLite schema migrations applied at startup by `internal/storage`:

- `0001_init.sql` — Initial schema for `system_metrics`, `process_metrics`, `baselines`, `incidents`, and `recommendations`.
- `0002_recommendations_index.sql` — Forward index `idx_recommendations_created` on `recommendations(created_at_ns)` to speed up retention pruning and size enforcement.
