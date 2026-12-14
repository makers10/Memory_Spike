# TASKS.md — Memory_Spike Development Tracker

## Current Phase: Phase 2 — Process-Level Memory Monitoring & Self-Exclusion (Completed)
- [x] Analyze requirements and safety invariants
- [x] Create modular Go repository structure (`cmd/`, `internal/`, `platform/`, `configs/`, `docs/`, `tests/`, `migrations/`, `web/`, `scripts/`)
- [x] Define canonical metric data models (`internal/metrics`) with distinct RSS/VMS/WorkingSet/PrivateBytes and PID-reuse identity
- [x] Define validated privacy-first configuration model (`internal/config`)
- [x] Define Go package interfaces across all `internal/*` and `platform/*` modules
- [x] Define deterministic mock collector framework (`tests/mocks`)
- [x] Write PRD, Architecture, Security, Threat Model, Test Plan, Roadmap, Decisions, and Changelog
- [x] **GATE:** User approval of Phase 0 architecture & implementation plan
- [x] Phase 1: Repository foundation & Go system collector (`gopsutil/v4`, Windows & Linux system metrics, bounded scheduler, structured logging, self-metrics, CLI entrypoints)
- [x] Phase 2: Process-level memory monitoring (`WorkingSet`/`PrivateBytes` on Windows, `RSS`/`VMS`/`Shared`/`Swap` on Linux, `PID+Name+StartTime` identity, privacy-safe `/proc/<pid>/comm` + `AppKey`, CPU% delta tracking, self-exclusion & bounded tracking)

## Queued Phases (Do Not Start Without Phase Gate Completion)
- [ ] Phase 3: Memory spike detection (MA, EWMA, hysteresis, cooldown, recovery)
- [ ] Phase 3: Memory spike detection (MA, EWMA, hysteresis, cooldown, recovery)
- [ ] Phase 4: Local SQLite storage, batched writes, retention & application baselines
- [ ] Phase 5: False-positive protection & noise filtering
- [ ] Phase 6: Investigation engine & memory leak trend analyzer
- [ ] Phase 7: Explainable recommendation builder (9 mandatory questions)
- [ ] Phase 8: Approval gateway (PID reuse + stale TTL checks) & append-only audit log
- [ ] Phase 9: Local authenticated API, dashboard & notification sinks
- [ ] Phase 10: Prediction engine, privacy hardening & cross-platform Windows/Linux validation
