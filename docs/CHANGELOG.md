# Changelog — Memory_Spike (MemGuard)

## [1.0.9] - 2026-12-20
### Fixed
- **Approval & Audit Safety (`internal/approval`, `internal/audit`, `internal/api`, `web/dashboard`):**
  - Prevented concurrent `ExecuteApproved` replay race via `executing` guard (`de0949b`).
  - Re-verified `PID + Name + StartTime` inside the inspect executor and tracked `identityVerified` accurately (`342ff8a`).
  - Fixed `FileLogger.Query` to return the most recent entries chronologically, stripped caller-supplied `hash`, enforced 20-digit archive timestamps with startup seeding, rejected symlinks, capped record size at 256 KiB, and truncated short/failed writes (`990a241`).
  - Kept approved non-expired proposals visible via `ListActive` so the dashboard completes `Approve -> Execute` (`8648826`).
  - Enforced fail-closed audit writes (using `context.WithoutCancel` + 5s timeout post-execution), policy-denial finalization/auditing, post-identity-check TTL revalidation, and eviction protection for `StatusApproved` proposals (`c5c5490`).
  - Hardened local HTTP API with `CORP`/`COOP`, stricter CSP (`frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'`), `MaxHeaderBytes`, `Start` re-entrancy guard, IPv4-mapped IPv6 rate-limit normalization, oldest-entry eviction after expiry pruning, strict JSON trailing-token & `null` checks, `Content-Type` enforcement when present, buffered `writeJSON`, sanitized sentinel error mapping, non-nil empty arrays, and `GET /api/v1/audit/verify` (`215b004`).
- **Storage & Config Hardening (`internal/storage`, `migrations`, `internal/config`):**
  - Added forward migration `migrations/0002_recommendations_index.sql`, enabled `PRAGMA secure_delete = ON`, applied `0600` perms to DB/WAL/SHM files, clamped `uint64` to `int64`, sanitized `NaN`/`Inf` floats, preserved zero `StartTime`, returned newest `limit` rows ascending, prevented orphan recommendations in `EnforceMaxSize`/`PruneOlderThan`, compacted once using live page counts, and included `-wal` in `DatabaseSizeBytes` (`87a91e9`).
  - Counted and zeroed dropped `BatchWriter` tails, added `OnDrop`/`DroppedCount`, and guarded `Flush`/`Close`/`Reset` with `flushMu` and `resetGen` (`1c58c2f`).
  - Tightened `Config.Validate()` and `LoadFromFile()` with 1 MiB cap, trailing-JSON rejection, finite float guards, upper bounds, SQLite `file:` URI rejection, DB/audit path separation, non-loopback HTTP API rejection while TLS is absent, port/token/logging/baseline checks, and case-insensitive loopback matching (`7523fce`).
- **Privacy & Cloud AI Security (`internal/privacy`, `internal/alerting`):**
  - Expanded `StrictRedactor` (JSON-quoted/escaped/URL-encoded paths, all URI-scheme credentials, `Basic` auth, raw JWT/AWS/GitHub/OpenAI keys, PEM keys, CLI flags), redacted `ProcessInvolved`/IDs, forced username redaction on outbound AI, failed closed on nil redactor, added `FuzzStrictRedactor`, and redacted `LogNotifier` output (`f38ebf5`).
  - Hardened `HTTPExplanationClient` against SSRF (pinned safe IP dialer blocking link-local/metadata/private/unspecified/multicast IPs), rejected URL userinfo/query/fragment, allowlisted `APIKeyEnv`, capped outbound payload (`64 KiB`) and timeout (`<= 60s`), stripped C1/BiDi/zero-width chars, redacted API errors, and wrapped prompt telemetry in `<untrusted_redacted_telemetry>` tags (`9f9afc7`).
- **App Lifecycle, CI Race Fix & Platform Probes (`internal/app`, `internal/logging`, `cmd`, `internal/collector`, `platform/internal/sysprobe`, `internal/scheduler`):**
  - Added `logging.NewLoggerWithRedactor` and `run_id`, atomic symlink-safe `api.token` write/cleanup, `resetGen` in-flight wipe guard, race-safe `aiAdvisoryDispatcher`, split shutdown budgets, `advisory_only`/`untrusted_ai_output` log fields, and clean `flag.ErrHelp` exit `0` (`afc3701`).
  - Fixed the Linux `-race` CI failure introduced in `afc3701` by initializing `aiDispatcher` **before** `sched.Start(ctx)` (`026fe6e`). Verified green on GitHub Actions run `50655600025` (both Linux `-race` and Windows jobs passed).
  - Marked collector health degraded on process-collection failures, surfaced self-probe errors, cached `SelfProcessProbe` handle for real CPU% delta, guarded swap overflow & percentage bounds, moved `seen` after successful `readProcess`, avoided unbounded `cpuHistory` growth on `CollectProcessByPID`, reused a single scheduler `done` channel, and checked `ctx.Err()` in scheduler loops (`3c4d52c`).
- **Analytics & Core Accuracy (`internal/metrics`, `internal/detection`, `internal/baseline`, `internal/alerting`, `internal/analyzer`, `internal/investigation`, `internal/prediction`, `internal/recommendation`):**
  - Fixed `ProcessIdentity.Matches` duration overflow and invalid PID/Name matching (`e5e98ce`).
  - Tightened `gradualGrowthTrigger`, leak `elevatedDur` span, recovery `refStdDev`, sorted `growthMetrics`, 3-tick guard grace, identity check, and sawtooth trough checks (`deccc3d`).
  - Added `Flush` reset/version guards, persisted baseline blending, NTP backward-jump clamp, div-by-zero guard, 1s `StartTime` alert deduplication tolerance, max severity preservation during cooldown, and `Dismiss` rollback on hook error (`a9a437f`).
  - Added safe deltas, metric-kind checks, recent-reclaim downgrade, timestamp dedupe, dynamic `SupportingIDs`, `HistoryLookup` error surfacing, `n/a` missing OS metrics, bounded predictor series/3-tick eviction, `InsufficientHistory` rejection, and unique incident/recommendation/action IDs (`ddcb134`).
- **Dashboard UX/WCAG & CI Hygiene (`web/dashboard`, `.github/workflows/ci.yml`, `scripts`, `.gitattributes`):**
  - Replaced `window.prompt`/`window.confirm` with accessible `<dialog>`, added skip link, `aria-labelledby`, per-button `aria-label`s, `Enter` submit, JSON error parsing, `AbortController`/in-flight guard, KPI reset on errors/empty snapshot, auto-refresh pause on `401`/`403`/`429`/`5xx`/network error, raised border contrast (`#64748b`), and styled placeholders (`b508249`).
  - Added `permissions: contents: read`, `concurrency`, `timeout-minutes`, `go-version-file: go.mod`, `go mod verify`, Linux `verify.sh` parity, PowerShell `try/finally` env restoration, and `.gitattributes` LF rules for `*.json`/`*.js`/`*.css`/`*.html` (`9cbe5e8`).

### Added / Hardened (Follow-up)
- **Windows Owner-Only ACLs (`internal/fssec`):** Replaced bare `os.Chmod(0o600)` calls with `fssec.RestrictOwnerOnly` (`0600` on Unix; protected NTFS DACL granting full access only to current user SID and Local SYSTEM on Windows via `golang.org/x/sys/windows`, promoted to direct dep in `go.mod`) across SQLite DB/WAL/SHM, audit logs, and ephemeral `api.token` (`c7faac4`).
- **Supply-Chain Pinning (`.github/workflows/ci.yml`, `.github/dependabot.yml`):** Pinned `actions/checkout` (`11d5960a326750d5838078e36cf38b85af677262` / `v4`) and `actions/setup-go` (`40f1582b2485089dde7abd97c1529aa768e1baff` / `v5`) to verified commit SHAs and added weekly Dependabot updates for `gomod` and `github-actions` (`b7db138`).
- **Polish (`internal/approval`, `internal/process`, `internal/storage`):** Trimmed proposal/decision fields, recorded post-exec `ExecutedAt`, clarified `SelfFilter` doc comment, and added oldest-baseline fallback pruning in `EnforceMaxSize` (`1dac0da`).
- **Docs (`SECURITY.md`, `docs/ROADMAP.md`, `docs/DECISIONS.md`, `scripts/README.md`, `migrations/README.md`, `web/dashboard/README.md`):** Updated stale Phase 0/1/4/9 notes, added ADR-006, and added `SECURITY.md`.

### Known Deferred Items
- Optional built-in TLS listener for non-loopback API binding (config rejects non-loopback `api.listen_address` while HTTP-only).

## [1.0.8] - 2026-12-18
### Fixed
- **LOW-004 (`internal/audit/file_logger.go`):** Added size-based JSONL log rotation (`NewFileLoggerWithOptions`, default `50 MiB`) preserving continuous SHA-256 hash chaining and verification across rotated archive segments.
- **LOW-005 (`internal/api/server.go`):** Passed incoming `*http.Request` to `http.NotFound` in static asset serving and validated JSON payloads on `POST /api/v1/approvals/{id}/execute`.
- **LOW-006 (`web/dashboard/index.html`, `web/dashboard/app.js`):** Added a 10-second auto-refresh toggle with automatic backoff on `401`/`429` responses.
- **LOW-007 (`internal/app/runner.go`):** Applied `StrictRedactor.RedactText` to structured recommendation summaries emitted to local application logs.

## [1.0.7] - 2026-12-18
### Fixed
- **BUG-002 (`internal/privacy/policy.go`):** Hardened `StrictRedactor` to redact quoted secret parameters, URL credentials, extended secret keys, and spaced Windows/POSIX home paths.
- **BUG-003 (`internal/app/runner.go`):** Moved Cloud AI `Explain` calls onto a bounded asynchronous `aiAdvisoryDispatcher` worker so external LLM latency never stalls `system_snapshot`.
- **BUG-004 & LOW-003 (`internal/app/runner.go`):** Persisted ephemeral default API bearer tokens to a restrictive `0600` `api.token` file cleaned up on shutdown, and bounded `HealthProvider` context duration.
- **BUG-005 & BUG-009 (`internal/baseline`, `internal/approval`, `internal/alerting`, `internal/detection`):** Bounded all in-memory maps (`windows`, `proposals`, `byID`/`byDedupe`, `trackers`) and clamped future `ActionProposal.CreatedAt` against TTL extension.
- **BUG-006 (`internal/storage/sqlite.go`, `internal/app/runner.go`):** Enforced `MaxDatabaseSizeMB` runtime pruning/compaction, pruned old `incidents`/`recommendations` in `PruneOlderThan`, and separated WAL read pool (`readDB`) from writer pool.
- **BUG-007 & BUG-008 (`internal/api/server.go`):** Added sliding-window `429` auth-failure rate limiting, `Referrer-Policy: no-referrer`, and sanitized HTTP `500` error responses.
- **Dashboard CSP, WCAG & LOW-001/LOW-002 (`web/dashboard`, `internal/api/server.go`):** Extracted `styles.css` and `app.js` to eliminate `'unsafe-inline'` CSP, added `<label>`, `<main>`, `aria-live`, `NaN`-safe formatting, stale-card cleanup on error, prediction-error display, and interactive action controls.
- **LOW-004 (`internal/audit/file_logger.go`) & Benchmarks (`internal/detection/detector_test.go`):** Converted `VerifyIntegrity` to constant-memory streaming verification and added `BenchmarkStatisticalDetectorEvaluate`.

## [1.0.6] - 2026-12-18
### Fixed
- Resolved BUG-001 where `POST /api/v1/history/delete` cleared SQLite tables without purging in-memory state, allowing `learner.Flush` / `batcher.Flush` to resurrect wiped baselines and snapshots.
- Added `Reset()` methods on `storage.BatchWriter`, `baseline.StatisticalLearner`, `detection.StatisticalDetector`, `detection.FalsePositiveGuard`, `prediction.TrendPredictor`, and `alerting.LifecycleManager`.
- Added synchronized `historyRetentionResetter` and `stateMu` in `internal/app/runner.go` so `DeleteAllHistory` atomically clears SQLite and all in-memory caches/buffers.
- Added regression tests in `internal/baseline/learner_test.go` and `internal/app/runner_test.go`.

## [1.0.5] - 2026-12-17
### Added
- Expanded security and validation test coverage across `internal/api/server_test.go`, `internal/approval/gateway_test.go`, `internal/privacy/http_client_test.go`, and `internal/config/config_test.go` (security headers, bearer auth rejection, trailing/oversized JSON checks, history-wipe validation, termination/unsupported-action blocking, PID name-mismatch protection, response size & output caps, and unsafe config guards).
- Added end-to-end threat-model verification suite (`TestThreatModelSecurityAndValidationEndToEnd`) in `tests/integration/security_validation_test.go` validating T1–T8 controls from `docs/THREAT_MODEL.md` and `docs/SECURITY.md`.

## [1.0.4] - 2026-12-16
### Fixed
- Added `.gitattributes` enforcing `eol=lf` for Go sources and Unix scripts (and `eol=crlf` for `.ps1`) so GitHub Actions `windows-latest` checkouts do not convert `.go` files to CRLF and trip `gofmt -l .` in `scripts/verify.ps1`.
- Added explicit `$LASTEXITCODE` checks after each `go` command in `scripts/verify.ps1`.

## [1.0.3] - 2026-12-16
### Added
- Implemented concrete OpenAI-compatible HTTP advisory explanation client (`privacy.HTTPExplanationClient`) in `internal/privacy/http_client.go` with HTTPS/loopback-HTTP enforcement, redirect blocking (`http.ErrUseLastResponse`), env-var bearer auth (`CloudAIAPIKeyEnv`), bounded `128 KiB` response reading, and control-character output sanitization.
- Extended `config.PrivacyConfig` and `Config.Validate()` (`internal/config/config.go`) with `cloud_ai_endpoint`, `cloud_ai_model`, `cloud_ai_api_key_env`, and `cloud_ai_timeout`.
- Wired optional `GuardedAIClient` advisory summarization into `internal/app/runner.go` on notified alerts without altering deterministic recommendations or approval workflows.
- Added config validation and `httptest.NewServer` security tests in `internal/config/config_test.go` and `internal/privacy/http_client_test.go`.

## [1.0.2] - 2026-12-16
### Added
- Implemented automatic expired-forecast outcome evaluation (`TrendPredictor.EvaluatePending`) with PID-reuse filtering in `internal/prediction/predictor.go`.
- Wired `EvaluatePending` into `internal/app/runner.go` and exposed `prediction_error_stats` on `GET /api/v1/health` (`internal/api/server.go`).
- Added unit, API, and live loopback daemon HTTP tests in `internal/prediction/predictor_test.go`, `internal/api/server_test.go`, and `internal/app/runner_test.go`.

## [1.0.1] - 2026-12-16
### Added
- Added end-to-end deterministic pipeline integration test (`tests/integration/pipeline_test.go`) and OS-live integration suites for Linux (`tests/integration/linux_e2e_test.go`) and Windows (`tests/integration/windows_e2e_test.go`).
- Enhanced `platform/linux/collector_test.go` with `/proc/<pid>/comm` privacy verification and consecutive CPU delta checks.
- Added GitHub Actions CI workflow (`.github/workflows/ci.yml`) running `gofmt`, `go vet`, `-race` + live Linux tests on `ubuntu-latest`, and Windows tests on `windows-latest`.
- Tidied `go.mod` and `go.sum` direct/indirect requirements.

## [1.0.0-phase10] - 2026-12-15
### Added
- Implemented `prediction.TrendPredictor` (`internal/prediction/predictor.go`) providing short-term process and system-pressure trend forecasts with confidence intervals, insufficient-history uncertainty gating (`RiskUncertain`), and realized prediction error tracking (`RecordOutcome`, `ErrorStats`).
- Implemented `privacy.Policy`, `StrictRedactor`, and `GuardedAIClient` (`internal/privacy/policy.go`) blocking external network/AI calls in `local_only` mode and scrubbing Windows/POSIX user paths, bearer tokens, and secret parameters.
- Wired `TrendPredictor` and `privacy.Policy` into `internal/app/runner.go`.
- Added cross-platform verification scripts (`scripts/verify.ps1`, `scripts/verify.sh`), unit tests (`internal/prediction/predictor_test.go`, `internal/privacy/policy_test.go`), and updated `TASKS.md` and `docs/CHANGELOG.md`.

## [0.10.0-phase9] - 2026-12-15
### Added
- Implemented `api.LocalServer` (`internal/api/server.go`) with constant-time bearer-token authentication, security headers, strict JSON input validation (`MaxBytesReader`, `DisallowUnknownFields`), `api.read_only` enforcement, health/snapshot/alerts/incidents/approvals/audit endpoints, and user history deletion.
- Implemented self-contained embedded dashboard UI (`web/dashboard/index.html`, `web/dashboard/embed.go`) with XSS output escaping and zero external network assets.
- Implemented `alerting.LogNotifier` and bounded `alerting.RingNotifier` (`internal/alerting/notifiers.go`).
- Wired `LocalServer` and `LogNotifier` into `internal/app/runner.go` with graceful shutdown.
- Added API security/validation tests (`internal/api/server_test.go`) and updated `TASKS.md` and `docs/CHANGELOG.md`.

## [0.9.0-phase8] - 2026-12-15
### Added
- Implemented `audit.FileLogger` (`internal/audit/file_logger.go`) writing append-only `0600` JSONL records with SHA-256 hash chaining (`VerifyIntegrity`) and time-filtered queries.
- Implemented `approval.SafeGateway` (`internal/approval/gateway.go`) and `DefaultReadOnlyExecutors` (`internal/approval/executors.go`) enforcing explicit human approval, TTL expiration checks (`ErrApprovalStale`), `read_only` mode gating, disabled process termination, live `PID + Name + StartTime` revalidation (`ErrPIDIdentityMismatch`), replay prevention, and audit logging.
- Wired `FileLogger` and `SafeGateway` into `internal/app/runner.go` and alert dismissal hooks.
- Added unit tests in `internal/audit/file_logger_test.go` and `internal/approval/gateway_test.go`; updated `TASKS.md` and `docs/CHANGELOG.md`.

## [0.8.0-phase7] - 2026-12-15
### Added
- Implemented `recommendation.Builder` (`internal/recommendation/builder.go`) generating validated recommendations answering all 9 mandatory explainability questions, separating `[Fact/...]` from `[Hypothesis ...]`, prioritizing read-only safe guidance, and requiring explicit approval on any impactful advisory action.
- Implemented `alerting.LifecycleManager` (`internal/alerting/manager.go`) with PID-identity-keyed deduplication, cooldown enforcement, escalation bypass, recovery transitions, notifier dispatch, and user dismissal hooked into `store.MarkDismissed`.
- Wired recommendation building, SQLite `recommendations` persistence, and alerting lifecycle into `internal/app/runner.go`.
- Added unit tests in `internal/recommendation/builder_test.go` and `internal/alerting/manager_test.go`; updated `TASKS.md` and `docs/CHANGELOG.md`.

## [0.7.0-phase6] - 2026-12-15
### Added
- Implemented `investigation.EvidenceInvestigator` (`internal/investigation/investigator.go`) gathering verifiable OS/process/baseline/lineage/swap/pressure facts and bounded, uncertainty-aware hypotheses without inventing root causes.
- Implemented `analyzer.TrendLeakAnalyzer` (`internal/analyzer/leak_analyzer.go`) enforcing PID-identity matching, distinct metric-kind filtering, and the 4 permitted verdicts (`no_evidence_detected`, `insufficient_evidence`, `possible_memory_leak`, `strong_evidence_of_sustained_memory_growth`) with explicit OS-metric limitations.
- Wired investigation, leak analysis, and SQLite incident persistence into `internal/app/runner.go`.
- Added unit tests in `internal/investigation/investigator_test.go` and `internal/analyzer/leak_analyzer_test.go`; updated `TASKS.md` and `docs/CHANGELOG.md`.

## [0.6.0-phase5] - 2026-12-15
### Added
- Implemented `detection.FalsePositiveGuard` (`internal/detection/guard.go`) enforcing startup warm-up grace (with critical host-pressure override), confident-baseline P99 tolerance for high static usage, GC/reclaim sawtooth oscillation damping, premature leak demotion when observation span or baseline confidence is insufficient, minimum confidence gating, and orphan-recovery suppression.
- Added `SuppressionStats` counters for observability and wired `FalsePositiveGuard` into `internal/app/runner.go`.
- Added deterministic false-positive and false-negative tests in `internal/detection/guard_test.go`.

## [0.5.0-phase4] - 2026-12-15
### Added
- Added embedded pure-Go SQLite persistence via `modernc.org/sqlite` (zero external SQL install or CGO required) with `migrations/0001_init.sql` and `migrations/embed.go`.
- Implemented `storage.SQLiteStore` (`internal/storage/sqlite.go`) with WAL mode, `0600` file permissions, atomic snapshot batch inserts, distinct nullable OS memory columns, baseline persistence, incident/recommendation storage, retention pruning, and full history deletion.
- Implemented `storage.BatchWriter` (`internal/storage/batcher.go`) with bounded buffering, latency/error telemetry hooks, and graceful recovery on transient DB failures.
- Implemented `baseline.StatisticalLearner` (`internal/baseline/learner.go`) computing median, P75/P90/P95/P99, mean/stddev, time-of-day buckets, SQLite persistence, and strict `insufficient` confidence gating when sample count or observation duration is below minimums.
- Wired `SQLiteStore`, `BatchWriter`, `StatisticalLearner`, and `BaselineLookup` into `internal/app/runner.go` and documented ADR-005 in `docs/DECISIONS.md`.

## [0.4.0-phase3] - 2026-12-15
### Added
- Implemented `detection.StatisticalDetector` (`internal/detection/detector.go`) supporting rolling moving averages, EWMA, OLS growth rate, consecutive-sample confirmation, hysteresis anti-flapping, alert deduplication, cooldowns, recovery signals, PID-reuse tracker reset, and dead-PID eviction.
- Differentiated `normal_workload`, `temporary_spike`, `sustained_high_usage`, `continuous_growth`, and `potential_memory_leak` while freezing reference adaptation during monotonic upward growth.
- Wired `StatisticalDetector` and detection latency recording into `internal/app/runner.go`.
- Added deterministic metric stream tests in `internal/detection/detector_test.go` covering normal variance, temporary spike + recovery, sustained plateau, gradual growth, cooldown deduplication, PID reuse, self-exclusion, and confident baseline integration.

## [0.3.0-phase2] - 2026-12-15
### Added
- Implemented `internal/process` (`LiveIdentityValidator` for PID-reuse verification, `PrivacySafeAppGrouper` stripping directory paths/usernames, and `SelfProcessFilter`).
- Implemented `platform/internal/sysprobe/process.go` with bounded `(PID, StartTime)` CPU% delta tracking, pruned dead-PID cache, and resilient per-process error skipping.
- Implemented Windows process collection (`WorkingSetBytes` + `PrivateBytes`, `PrimaryKind=private_bytes`) in `platform/windows` and Linux process collection (`/proc/<pid>/comm` privacy-safe naming, `RSSBytes`, `VMSBytes`, `SharedBytes`, `SwapBytes`, `PrimaryKind=rss_bytes`) in `platform/linux`.
- Updated `internal/collector/snapshot.go` and `internal/app/runner.go` to normalize `AppKey`, exclude MemGuard's own process from downstream incident feeds, and cap tracked processes to `MaxTrackedProcesses` by primary memory descending.
- Added unit and live process integration tests across `internal/process`, `internal/collector`, `platform/windows`, and `platform/linux`.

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
