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

## Post-Audit Enterprise Hardening (2026-12-19 to 2026-12-20)
- [x] Approval gateway concurrency race, TOCTOU PID verification, fail-closed audit, TTL recheck, eviction protection (`de0949b`, `342ff8a`, `c5c5490`)
- [x] Audit log query ordering, caller hash stripping, archive TS seeding, symlink/size/truncate safety (`990a241`)
- [x] Dashboard active approved proposals, accessible `<dialog>` modal, abort guard, KPI reset, WCAG contrast (`8648826`, `b508249`)
- [x] SQLite `secure_delete`, newest history ordering, safe compaction, batch drop tracking & reset guards (`87a91e9`, `1c58c2f`)
- [x] Config validation bounds, loopback-only API, file-size/trailing-JSON limits (`7523fce`)
- [x] Privacy redaction expansion, fuzz test, fail-closed AI client, SSRF-pinned dialer, env allowlist, BiDi/C1 sanitization (`f38ebf5`, `9f9afc7`)
- [x] App runner lifecycle hardening, logger redaction, atomic token file, `aiDispatcher` race fix (`afc3701`, `026fe6e`)
- [x] Collector/sysprobe degradation, cached self-probe, scheduler `done` channel reuse (`3c4d52c`)
- [x] Metrics, detection, guard, baseline, alerting, analyzer, investigator, predictor, recommendation fixes (`e5e98ce`, `deccc3d`, `a9a437f`, `ddcb134`)
- [x] API headers, strict JSON, rate-limit normalization, audit verify endpoint (`215b004`)
- [x] CI least-privilege permissions, concurrency, module verify, script parity, `.gitattributes` (`9cbe5e8`)
- [x] Verified `gofmt -l .`, `go vet -p 1 ./...`, `go test -p 1 -count=1 ./...`, and GitHub Actions Linux `-race` + Windows CI green (`026fe6e`–`0f96989`)
- [x] Windows NTFS owner-only DACL helper (`internal/fssec`) wired into SQLite, audit log, and `api.token` (`c7faac4`)
- [x] Pin GitHub Actions (`checkout`, `setup-go`) to exact verified commit SHAs and add `.github/dependabot.yml` (`b7db138`)
- [x] Trim approval fields, clarify `SelfFilter` doc, prune oldest baselines as fallback (`1dac0da`)
- [x] Update stale docs (`ROADMAP.md`, `DECISIONS.md`, READMEs) and add `SECURITY.md`
- [ ] Optional future work: Built-in TLS listener if non-loopback API binding is ever required (currently rejected in config)
