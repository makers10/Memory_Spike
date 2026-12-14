# Memory_Spike (MemGuard)

Intelligent, local-first, cross-platform system resource monitoring and memory anomaly analysis written in Go.

## Core Workflow

`MONITOR -> INVESTIGATE -> EXPLAIN -> RECOMMEND -> USER APPROVAL`

MemGuard defaults to **read-only, local-only** operation:
- Never terminates processes or alters system state automatically.
- Separates platform memory accounting (`RSS`, `VMS`, `Working Set`, `Private Bytes`).
- Requires historical baseline confidence and multi-sample validation before flagging anomalies.
- Enforces explicit human approval with PID-reuse and stale-TTL validation.

## Repository Layout

- `cmd/memguard` — Primary monitoring, analysis, and local API service
- `cmd/memguard-agent` — Lightweight host collection agent
- `internal/` — Modular OS-independent domain packages (metrics, config, collector, detection, baseline, investigation, analyzer, prediction, recommendation, approval, audit, storage, privacy, alerting, api, scheduler, process)
- `platform/` — OS-specific collector adapters (`windows/`, `linux/`, `darwin/`)
- `tests/mocks/` — Deterministic synthetic metric stream and fault-injection framework
- `docs/` — [PRD](docs/PRD.md), [Architecture](docs/ARCHITECTURE.md), [Security](docs/SECURITY.md), [Threat Model](docs/THREAT_MODEL.md), [Test Plan](docs/TEST_PLAN.md), [Roadmap](docs/ROADMAP.md), [Decisions](docs/DECISIONS.md), [Changelog](docs/CHANGELOG.md)
