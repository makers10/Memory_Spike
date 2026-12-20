# Security Policy — Memory_Spike (MemGuard)

## Safety & Privacy Design

MemGuard is designed to run **local-only and read-only by default**:

- `privacy.local_only: true` blocks outbound network and cloud AI calls.
- `approval.mode: read_only` prevents non-read-only actions; no process is ever terminated automatically without explicit human approval.
- Every approved action re-validates `PID + Name + StartTime` and approval TTL (`ExpiresAt`) before execution.
- Local API binds strictly to loopback addresses while TLS is not configured, with constant-time bearer-token authentication and rate limiting.
- Sensitive local files (SQLite DB/WAL/SHM, append-only SHA-256 hash-chained audit logs, ephemeral `api.token`) are restricted via `internal/fssec` (`0600` on Unix; protected owner + Local SYSTEM NTFS DACL on Windows).
- Optional opt-in cloud AI explanations are redacted by `StrictRedactor`, wrapped in `<untrusted_redacted_telemetry>` framing, routed through an SSRF-hardened pinned IP dialer, and treated strictly as untrusted advisory text.

## Reporting a Vulnerability

If you discover a security vulnerability, please report it privately to the repository maintainer via GitHub Security Advisories or private issue disclosure before publishing details publicly. Include reproduction steps, affected commit SHA, and expected vs actual behavior.
