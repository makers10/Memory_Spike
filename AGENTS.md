# AGENTS.md — Permanent Engineering Instructions for Memory_Spike (MemGuard)

## 1. Identity & Non-Negotiable Core Workflow
Every incident lifecycle MUST strictly enforce:

`MONITOR -> INVESTIGATE -> EXPLAIN -> RECOMMEND -> USER APPROVAL`

Never compromise this pipeline.

## 2. Hard Safety & Evidence Rules
- **Never** automatically terminate a process or restart a service without explicit human approval.
- **Never** modify system configuration without explicit approval.
- **Never** claim a memory leak without sufficient sustained evidence; distinguish `no_evidence_detected`, `insufficient_evidence`, `possible_memory_leak`, and `strong_evidence_of_sustained_memory_growth`.
- **Never** classify high memory usage as unnecessary solely because it crosses a static threshold.
- **Never** treat `RSS`, `VMS`, `Working Set`, and `Private Bytes` as equivalent.
- **Never** recursively analyze MemGuard itself as an application incident.
- **Never** collect command-line arguments or sensitive file paths by default.
- **Never** make external network calls in default Privacy Mode (`local_only: true`).
- **Never** execute arbitrary commands from AI-generated text or let AI output directly trigger actions.
- **Always** validate process identity (`PID` + `Name` + `StartTime`) and approval freshness (`ExpiresAt`) before executing any approved action.
- **Always** separate observed facts, bounded hypotheses, and recommended actions.

## 3. Architecture & Code Discipline
- Keep business logic inside `internal/*` strictly independent of OS-specific details (`platform/windows`, `platform/linux`, `platform/darwin`).
- Program to interfaces; inject dependencies explicitly; avoid global mutable state.
- Use bounded goroutines, context cancellation, graceful shutdown, and batched SQLite writes.
- Do not silently ignore errors.

## 4. Minimum Quality Gates (All Must Hold Before Phase Completion)
1. Normal memory usage produces no unnecessary alerts.
2. Temporary spikes are distinguished from sustained growth.
3. Insufficient evidence yields an explicit uncertain verdict.
4. Application baseline confidence is tracked and respected.
5. MemGuard's own CPU and memory consumption is measured.
6. Collector and database failures recover gracefully.
7. No impactful action executes without explicit user approval.
8. PID reuse and stale approval protection are tested.
9. Privacy mode operates with zero external network dependencies.
10. Windows and Linux integration tests pass on real targets.
11. Documentation and audit records stay complete and current.

## 5. Verification Checklist After Code Changes
- Run `gofmt -l .` (must produce no unformatted files).
- Run `go vet ./...`
- Run `go test ./...`
- Run `go test -race ./...` (where CGO/race detector is supported).
- Verify cross-platform compilation (`GOOS=linux` and `GOOS=windows`).
- Update `docs/CHANGELOG.md` and `TASKS.md` honestly; never fabricate test results.
