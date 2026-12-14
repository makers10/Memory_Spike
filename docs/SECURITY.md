# Security Architecture & Controls — Memory_Spike (MemGuard)

## 1. Principle of Least Privilege
- Run as an unprivileged user by default; never require administrator/root privileges for standard monitoring.
- Only request elevated privileges if a future optional diagnostic explicitly requires it, clearly gated behind user approval.

## 2. Safe Default Posture
- `approval.mode` defaults to `read_only`.
- `approval.allow_process_termination` defaults to `false` and is rejected by config validation if enabled in `read_only` mode.
- `privacy.local_only` defaults to `true` (no telemetry, no cloud AI, no outbound sockets).
- `privacy.collect_command_line_args` and `privacy.collect_sensitive_paths` default to `false` to prevent leaking tokens, passwords, or secrets passed via CLI flags.

## 3. Local Data & API Protection
- SQLite database files and audit logs must be created with restrictive file permissions (`0600` on POSIX / owner-restricted ACLs on Windows).
- Local HTTP API binds strictly to loopback (`127.0.0.1:8787`) and requires bearer token authentication (`api.require_auth_token: true`) and read-only mode (`api.read_only: true`) by default.
- All API inputs are strictly validated (schema, bounds, unknown fields rejected).

## 4. Action Execution & AI Safety Boundaries
- **PID Reuse Protection:** Before executing any approved action, `process.IdentityValidator` re-queries the live OS process and verifies `PID`, `Name`, and `StartTime` match within tolerance.
- **Stale Approval Rejection:** Approvals expire after `approval.approval_ttl` (default `5m`). Expired approvals are rejected and logged as `action_stale_denied`.
- **AI Isolation:** Optional cloud AI explanation providers only receive redacted summaries when explicitly opted in (`local_only: false` and `cloud_ai_enabled: true`). AI output is purely informational and can never trigger commands or approvals.
- **Audit Integrity:** Every proposal, approval, rejection, dismissal, stale denial, PID mismatch denial, and execution outcome is written to an append-only audit log (`internal/audit`).
