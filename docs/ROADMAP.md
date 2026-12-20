# Development Roadmap — Memory_Spike (MemGuard)

Phases MUST proceed sequentially. Do not start a phase until the prior phase satisfies its acceptance criteria and tests pass.

| Phase | Scope | Key Acceptance Criteria |
|---|---|---|
| **Phase 0** | Architecture, repo layout, Go interfaces, config & metric models, testing strategy, docs | Compiles & passes `go vet`, `go test`, cross-compile; user approves plan. (Completed) |
| **Phase 1** | Foundation & system collector (`gopsutil`, Windows & Linux system metrics, scheduler, self-metrics) | Collects RAM/Swap/CPU/Disk on Windows & Linux; graceful collector failure recovery; bounded goroutines. |
| **Phase 2** | Process-level monitoring (`ProcessIdentity`, distinct WorkingSet/PrivateBytes/RSS/VMS, self-exclusion) | Separate metric fields verified on Windows & Linux; MemGuard excluded from incident pipeline. |
| **Phase 3** | Memory spike detection (MA, EWMA, consecutive samples, hysteresis, cooldown, recovery) | Deterministic tests pass for normal, temp spike + recovery, sustained high, and sudden spike. |
| **Phase 4** | Local SQLite storage, batched writes, retention & historical baselines (median, percentiles, confidence) | Insufficient data yields `insufficient` confidence; batched writes & DB error recovery tested. |
| **Phase 5** | False-positive protection & noise filtering | Zero alerts on normal workload & startup churn; temporary spikes never labeled as leaks. |
| **Phase 6** | Investigation engine & memory leak analyzer | Collects lineage, pressure, swap, growth rate; outputs exact 4 leak verdicts conservatively. |
| **Phase 7** | Explainable recommendation engine | Every recommendation answers all 9 mandatory questions; facts vs hypotheses separated. |
| **Phase 8** | Approval gateway & append-only audit log | Read-only default; PID-reuse & stale-TTL approvals rejected; all decisions audited. |
| **Phase 9** | Local authenticated HTTP API, dashboard & notification sinks | Loopback-only, token-authenticated, input-validated API; dismissal & approval UI flows. |
| **Phase 10** | Prediction engine, privacy hardening & cross-platform validation | Trend forecasts with error tracking; zero outbound calls in privacy mode; Windows + Linux integration pass. (Completed) |

All 10 phases and post-audit enterprise hardening passes are complete. See [TASKS.md](../TASKS.md) and [CHANGELOG.md](CHANGELOG.md) for commit-level verification history.
