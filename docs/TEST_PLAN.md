# Testing Strategy & Test Plan — Memory_Spike (MemGuard)

## 1. Deterministic Testing Principles
- All detection, baseline, investigation, and leak-analysis tests run against deterministic synthetic metric streams via `tests/mocks.MockCollector` (no flaky wall-clock or live-OS dependencies in unit suites).
- Every concurrency-capable package must pass `go test -race ./...`.
- Both **false-positive** (normal workloads, temporary spikes) and **false-negative** (gradual leak, sustained growth) rates are tested explicitly.

## 2. Mandatory Mock Collector Scenarios
`tests/mocks.ScenarioKind` defines deterministic fixtures for:
1. `normal_memory_usage` — steady variance within baseline -> zero alerts.
2. `sudden_memory_spike` — sharp jump sustained across `ConsecutiveSamplesRequired` -> anomaly detected.
3. `temporary_spike_with_recovery` — brief spike followed by return within hysteresis band -> classified `temporary_spike`, not `potential_memory_leak`, recovery confirmed.
4. `gradually_increasing_memory` — slow positive slope over extended window -> `possible_memory_leak` / `strong_evidence_of_sustained_memory_growth`.
5. `sustained_high_memory` — plateau above baseline without monotonic growth -> `sustained_high_usage`, not leak.
6. `multi_process_pressure` — aggregate system RAM pressure caused by multiple cooperating processes.
7. `process_termination_during_sampling` — target exits mid-cycle -> clean handling, no crash or stale stuck alert.
8. `pid_reuse` — PID reassigned to a new `Name`/`StartTime` -> `ProcessIdentity.Matches` returns `false`, pending approvals rejected.
9. `missing_process_info` — partial fields or permission denied on single process -> warning logged, other processes still collected.
10. `collector_failure` — transient collector errors -> `HealthStatus` degrades, scheduler survives and recovers cleanly.
11. `insufficient_baseline` — fewer than `MinSampleCount` or shorter than `MinObservationDuration` -> `ConfidenceInsufficient`, leak verdict reports `insufficient_evidence`.
12. `app_startup_shutdown` — initial allocation ramp and teardown -> filtered from leak claims.
13. Database write failures & graceful `context.Context` shutdown/cancellation.

## 3. Cross-Platform Integration Gates
- **Windows:** Live integration tests under `platform/windows` verify `WorkingSetBytes`, `PrivateBytes`, `VMSBytes`, system RAM/swap/CPU/disk, and self-overhead measurement.
- **Linux:** Live integration tests under `platform/linux` verify `RSSBytes`, `VMSBytes`, `PrivateBytes`, `SwapBytes`, `/proc` permissions handling, and self-overhead measurement.
- **CI/Local Verification:** `gofmt`, `go vet ./...`, `go test ./...`, `go test -race ./...`, plus cross-compilation (`GOOS=windows`, `GOOS=linux`).
