# Product Requirements Document (PRD) — Memory_Spike (MemGuard)

## 1. Vision & Philosophy
**Memory_Spike (MemGuard)** is a local-first, cross-platform intelligent system monitoring and memory anomaly analysis tool written in Go. It is designed to be:
- **Accurate over aggressive** — avoids alert fatigue via baselines, hysteresis, and consecutive-sample checks.
- **Evidence-based over assumption-based** — separates verified OS metrics from bounded hypotheses.
- **Explainable over mysterious** — answers 9 explicit questions for every recommendation.
- **Privacy-first over cloud-dependent** — local SQLite storage, zero telemetry, no CLI-arg capture by default.
- **Resource-efficient over resource-intensive** — bounded goroutines, batched writes, self-monitoring.
- **User-controlled over autonomous** — mandatory `MONITOR -> INVESTIGATE -> EXPLAIN -> RECOMMEND -> USER APPROVAL` workflow.

## 2. Target Platforms
- **Initial:** Windows, Linux
- **Future:** macOS (`platform/darwin`)

## 3. Core Functional Scope
| Area | Key Requirements |
|---|---|
| **A. System Monitoring** | Total/Used/Available/Cached RAM, Swap, CPU, Disk, and per-process memory/CPU/PID/PPID/StartTime/Name. Strictly distinguish RSS, VMS, Working Set, and Private Bytes. |
| **B. Spike Detection** | Configurable intervals, thresholds, moving averages, EWMA, consecutive validation, hysteresis, deduplication, cooldown, recovery detection. Distinguish normal workload, temporary spike, sustained high usage, continuous growth, potential leak. |
| **C. Application Baselines** | Per-application historical medians, percentiles (P50–P99), time-of-day buckets, observation duration, and explicit confidence levels. Never claim confident baselines from insufficient data. |
| **D. False Positive Protection** | Minimum observation windows, multiple independent checks, baseline comparison, noise filtering, cooldown, recovery confirmation. |
| **E. Investigation Engine** | Collect current/previous memory, growth rate, baseline, process age, CPU, PPID/child lineage, system pressure, swap activity. Output confidence-scored hypotheses without inventing causes. |
| **F. Memory Leak Analysis** | Sustained growth & long-term trend analysis labeled strictly as: `no_evidence_detected`, `insufficient_evidence`, `possible_memory_leak`, or `strong_evidence_of_sustained_memory_growth`. |
| **G. Explainable Recommendations** | Must answer: What happened, which process, how much memory, baseline comparison, why unusual, supporting evidence, uncertainties, suggested user actions, and expected impact/risks. |
| **H. Prediction Engine** | Short-term trend forecast, memory pressure risk, confidence intervals, and prediction error tracking. |
| **I. Privacy Mode** | Local-only SQLite, zero external calls/telemetry by default, retention limits, history wipe, redaction, opt-in AI only. |
| **J. Approval & Action Gateway** | Read-only default, no automatic termination, explicit confirmation with impact/risks, PID+StartTime revalidation, stale-TTL rejection, audit logging. |

## 4. Non-Negotiable Acceptance Gates
1. Normal memory usage causes zero unnecessary alerts.
2. Temporary spikes are distinguished from sustained growth.
3. Insufficient evidence returns an uncertain verdict.
4. Application baseline confidence is tracked and enforced.
5. MemGuard's own CPU and RAM consumption is continuously measured.
6. Collector and database failures degrade gracefully and recover.
7. Impactful operations never run without explicit user approval.
8. PID reuse and stale approvals are explicitly tested and blocked.
9. Privacy mode functions with zero external network dependency.
10. Windows and Linux integration tests pass on real environments.
11. Documentation and audit logs remain complete and verifiable.
