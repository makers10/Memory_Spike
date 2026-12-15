# TASKS.md — Memory_Spike Development Tracker

## Current Phase: Phase 10 — Prediction Engine, Privacy Hardening & Cross-Platform Validation (Completed)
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
- [x] Phase 3: Memory spike detection (`StatisticalDetector` with moving average, EWMA, OLS growth slope, hysteresis, consecutive-sample confirmation, cooldown deduplication, recovery detection, PID-reuse tracker reset)
- [x] Phase 4: Local embedded SQLite storage (`modernc.org/sqlite`, zero external SQL/CGO), batched writes, retention pruning, full history wipe, and confidence-gated historical baselines (`internal/baseline`)
- [x] Phase 5: False-positive protection & noise filtering (`FalsePositiveGuard` with startup grace, critical-pressure override, baseline P99 tolerance, GC sawtooth damping, premature leak demotion, orphan-recovery suppression, and suppression stats)
- [x] Phase 6: Investigation engine (`EvidenceInvestigator`) and conservative memory leak trend analyzer (`TrendLeakAnalyzer` emitting exact 4 verdicts) wired into SQLite `incidents` persistence
- [x] Phase 7: Explainable recommendation builder (`recommendation.Builder` answering all 9 mandatory questions with Fact/Hypothesis separation & read-only defaults) and alert lifecycle manager (`alerting.LifecycleManager` with deduplication, cooldown, recovery, and user dismissal)
- [x] Phase 8: Human-in-the-loop approval gateway (`approval.SafeGateway` with read-only defaults, stale-TTL rejection, live PID+StartTime revalidation, no auto-termination) and tamper-evident append-only audit log (`audit.FileLogger`)
- [x] Phase 9: Local authenticated loopback API (`api.LocalServer` with constant-time bearer auth, strict JSON input validation, read-only posture), embedded zero-CDN HTML dashboard (`web/dashboard`), and notification sinks (`LogNotifier`, `RingNotifier`)
- [x] Phase 10: Historical trend-based prediction (`prediction.TrendPredictor` with confidence bounds, pressure risk, and error tracking), privacy hardening (`privacy.Policy`, `StrictRedactor`, `GuardedAIClient`), and cross-platform verification scripts (`scripts/verify.ps1`, `scripts/verify.sh`)

## All 10 Planned Roadmap Phases Complete
