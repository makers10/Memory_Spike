# System Architecture — Memory_Spike (MemGuard)

## 1. High-Level Pipeline
Every detected anomaly passes through five decoupled stages with strict data contracts:

```mermaid
flowchart LR
    M["1. MONITOR<br/>platform/* + collector + scheduler"] --> D["2. DETECT & BASELINE<br/>detection + baseline"]
    D --> I["3. INVESTIGATE<br/>investigation + analyzer + prediction"]
    I --> E["4. EXPLAIN & RECOMMEND<br/>recommendation + alerting"]
    E --> A["5. USER APPROVAL<br/>approval + audit"]
    M --> S["storage (SQLite batched)"]
    I --> S
    A --> AU["audit (append-only)"]
```

## 2. Package Boundaries & Responsibilities
- **`cmd/memguard` & `cmd/memguard-agent`**: Binary entrypoints, wiring, signal handling, and graceful shutdown.
- **`internal/metrics`**: Pure, OS-neutral data models (`MetricSnapshot`, `SystemResourceMetrics`, `ProcessMetrics`, `ProcessIdentity`, `SelfMetrics`). Enforces distinct pointer-backed fields for `RSSBytes`, `VMSBytes`, `WorkingSetBytes`, and `PrivateBytes`.
- **`internal/config`**: Validated configuration model enforcing safe, privacy-first defaults.
- **`internal/collector` & `platform/{windows,linux,darwin}`**: OS-specific collection sits strictly behind `collector.PlatformCollector` using Go build tags. Common business logic never imports OS packages directly.
- **`internal/process`**: `ProcessIdentity` verification (`PID + Name + StartTime`), privacy-safe `AppKey` mapping, parent-child lineage, and self-process exclusion (`ExcludeSelf`).
- **`internal/scheduler`**: Bounded worker pool and deterministic tick loop using `context.Context` cancellation—no unbounded goroutines.
- **`internal/baseline`**: Streaming/persisted percentile and confidence computation across observation windows.
- **`internal/detection`**: Moving average, EWMA, consecutive-sample confirmation, hysteresis, cooldown, and recovery detection.
- **`internal/investigation` & `internal/analyzer`**: Corroborates process spikes against system pressure, swap, CPU, and lineage; produces bounded hypotheses and one of the four allowed leak verdicts.
- **`internal/prediction`**: Short-term trend extrapolation with confidence bounds and realized error tracking.
- **`internal/recommendation`**: Formats findings into the 9 mandatory explainability fields.
- **`internal/approval` & `internal/audit`**: Enforces read-only default, explicit approval, TTL freshness, PID-reuse verification, and append-only audit records.
- **`internal/storage`**: Local SQLite persistence with batched writes (`BatchSize`, `FlushInterval`) and retention pruning.
- **`internal/privacy` & `internal/api`**: Local-only network isolation, username/path redaction, and authenticated loopback HTTP API (`127.0.0.1`).

## 3. Concurrency & Resource Budget
- Fixed worker concurrency (`agent.max_concurrent_workers`, default `4`).
- Sampling interval bounded between `1s` and `5m` (default `10s`).
- Overlap-skipping scheduler prevents runaway backlogs if a collection cycle stalls.
- Batched SQLite transactions amortize disk I/O.
- `SelfCollector` tracks MemGuard's heap, RSS/working set, goroutine count, sampling latency, detection latency, DB write latency, and error counters.
