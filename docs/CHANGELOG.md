# Changelog — Memory_Spike (MemGuard)

## [0.2.0-phase1] - 2026-12-14
### Added
- Added `github.com/shirou/gopsutil/v4` dependency for cross-platform system metrics.
- Implemented privacy-conscious structured `slog` logger (`internal/logging`).
- Implemented bounded worker-pool periodic scheduler (`internal/scheduler`) with overlap skipping, panic isolation, error recovery, and graceful shutdown.
- Implemented `RuntimeSelfCollector` and `DefaultSnapshotCollector` (`internal/collector`) tracking MemGuard's own heap/memory/goroutines/latencies/error counts and health recovery.
- Implemented shared `platform/internal/sysprobe` and OS-specific system collectors in `platform/windows` and `platform/linux` (with `SwapDevicesWithContext` fallback on Windows when PDH swap counters are restricted), plus `platform/factory_*.go`.
- Wired `cmd/memguard` and `cmd/memguard-agent` via `internal/app` supporting `-config`, `-once`, and SIGINT/SIGTERM graceful shutdown.
- Added unit and live Windows integration tests (`platform/windows/collector_test.go`, `platform/linux/collector_test.go`, `internal/scheduler/scheduler_test.go`, `internal/collector/snapshot_test.go`, `internal/app/runner_test.go`).

## [0.1.0-phase0] - 2026-12-14
### Added
- Initialized Go module `github.com/memory-spike/memguard` and modular repository structure (`cmd/`, `internal/`, `platform/`, `configs/`, `docs/`, `tests/`, `migrations/`, `web/`, `scripts/`).
- Defined canonical, non-conflated system and process metric data models (`internal/metrics`) with `ProcessIdentity` PID-reuse protection.
- Implemented validated, privacy-first, read-only default configuration model (`internal/config`) and example config (`configs/memguard.example.json`).
- Defined Go interfaces for all domain packages (`collector`, `process`, `scheduler`, `baseline`, `detection`, `investigation`, `analyzer`, `prediction`, `recommendation`, `approval`, `audit`, `storage`, `privacy`, `alerting`, `api`) and build-tagged platform stubs (`windows`, `linux`, `darwin`).
- Created deterministic mock collector test harness contract (`tests/mocks`) and foundational unit tests.
- Authored `AGENTS.md`, `TASKS.md`, `README.md`, and complete `docs/` suite (`PRD`, `ARCHITECTURE`, `SECURITY`, `THREAT_MODEL`, `TEST_PLAN`, `ROADMAP`, `DECISIONS`, `CHANGELOG`).
