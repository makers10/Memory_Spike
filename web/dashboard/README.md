# Web Dashboard

Embedded zero-CDN local dashboard served from `internal/api` under a strict Content Security Policy (no `'unsafe-inline'`, `frame-ancestors 'none'`).

- **`index.html`** — Accessible HTML layout (`<main>`, skip link, labeled bearer token input, native `<dialog>` confirmations, `aria-labelledby` sections).
- **`styles.css`** — High-contrast dark theme (`>= 3:1` non-text border contrast, styled placeholders, focus rings).
- **`app.js`** — Authenticated API client with `AbortController` in-flight guards, KPI reset on errors/empty snapshots, auto-refresh backoff on `401`/`403`/`429`/`5xx`/network errors, and full `Approve -> Execute` workflow support.
