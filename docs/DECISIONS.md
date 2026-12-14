# Architecture Decision Records (ADRs) — Memory_Spike (MemGuard)

## ADR-001: Project Identity vs Binary Naming
- **Context:** The project is named `Memory_Spike`, while architectural directories and runtime components refer to `memguard` / `memguard-agent`.
- **Decision:** Use `github.com/memory-spike/memguard` as the Go module path, `Memory_Spike` as the repository/product project title, and `memguard` / `memguard-agent` as the service/agent binary names under `cmd/`.
- **Status:** Accepted (Phase 0).

## ADR-002: Strict Separation of OS Memory Metrics
- **Context:** Windows (`WorkingSet`, `PrivateBytes`, `VMS`) and Linux (`RSS`, `VMS`, `Private`, `Swap`) measure fundamentally different OS memory concepts.
- **Decision:** Model each metric as an explicit nullable `*uint64` field on `metrics.ProcessMemoryMetrics` paired with `PrimaryKind` (`MemoryMetricKind`), never collapsing them into a single generic `MemoryBytes` field.
- **Status:** Accepted (Phase 0).

## ADR-003: Zero Third-Party Dependencies in Phase 0 Foundation
- **Context:** Phase 0 defines repository structure, interfaces, models, configuration validation, and test harness contracts prior to Phase 1 collector/SQLite implementation.
- **Decision:** Keep Phase 0 pure Go standard library (`encoding/json`, `net`, `testing`, `time`) so models, interfaces, and mock contracts compile and pass `go vet` / `go test` immediately. Add `gopsutil`, SQLite driver, structured logging (`slog` stdlib + optional handler), and `testify` cleanly when entering Phases 1 & 4.
- **Status:** Accepted (Phase 0).

## ADR-004: Read-Only, Local-First, Privacy-First Defaults
- **Context:** Autonomous process termination or silent telemetry creates high operational and privacy risks.
- **Decision:** `Config.Validate()` enforces `ExcludeSelf: true`, `RequirePIDAndStartTimeMatch: true`, `ConsecutiveSamplesRequired >= 2`, `LocalOnly: true` blocking telemetry/cloud AI, and `AllowProcessTermination: false` when `ModeReadOnly` is active.
- **Status:** Accepted (Phase 0).
