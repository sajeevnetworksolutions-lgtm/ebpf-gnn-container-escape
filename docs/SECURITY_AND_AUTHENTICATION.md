# Enterprise Security, Authentication & RBAC Architecture

> **Deployment Mode Disclosure:** The telemetry simulator (`synthetic_simulator`) and Kubernetes containment engine (`simulation_dry_run`) operate cleanly in software simulation when Linux >= 5.8 BTF or live Kubernetes cluster APIs are absent. All authentication, session persistence, CSRF protection, rate limiting, and RBAC permission checks execute against a real SQLite-backed backend (`dashboard/auth.py`) and Argon2id cryptography.

---

## 1. Authentication & Cryptographic Architecture

| Control | Implementation | Details |
|---|---|---|
| **Password Hashing** | `argon2-cffi` (**Argon2id**) | `time_cost=3`, `memory_cost=65536` (64 MiB), `parallelism=2`, `hash_len=32`, `salt_len=16`; automatic rehash upgrade on login. |
| **Password Policy** | Server-enforced validation | Minimum `12` characters (max `128`), at least `3` of 4 classes (uppercase, lowercase, digit, symbol). |
| **Session Storage** | Server-side SQLite (`data/soc_auth.db`) | Raw session IDs are **never** stored in the database; only `HMAC-SHA256(secret, raw_token)` digests are stored. |
| **Cookie Hardening** | `HttpOnly; SameSite=Strict; Path=/` | `Secure` flag is automatically added when `EBPF_GNN_COOKIE_SECURE=1` or `X-Forwarded-Proto: https`. Zero tokens or passwords in browser `localStorage` or `sessionStorage`. |
| **CSRF Protection** | Server-issued `X-CSRF-Token` | Verified in constant time (`hmac.compare_digest`) on all cookie-authenticated mutating `POST` requests. |
| **Brute-Force Protection** | Sliding-window rate limit + per-(IP, account) throttle | Per-IP login rate limit (`12` req / `60s` -> `429`), plus bounded per-(IP, account) exponential backoff (`30s`..`120s`, capped at `300s`) returning uniform `401` externally to prevent enumeration & lockout DoS. |
| **Secret Key Management** | `EBPF_GNN_SECRET_KEY` env or CSPRNG file | Reads `EBPF_GNN_SECRET_KEY`; if unset, generates a 256-bit `secrets.token_hex(32)` key stored locally in `data/.auth_secret` with owner-only permissions (`0o600` POSIX / `icacls` NTFS). |
| **Security Headers** | Sent on every HTTP response | Strict per-request nonce `Content-Security-Policy` (no `script-src 'unsafe-inline'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`. |
| **Privilege Escalation Prevention** | Backend RBAC + mitigation boundary + last-admin guard | Non-`super_admin` callers get `403`; `security_analyst` ingestion/simulation queues alerts as `PENDING_ADMIN_APPROVAL` instead of auto-mitigating (`soc:mitigate` required); last active `super_admin` cannot be demoted or deactivated (`409`). |

---

## 2. Role-Based Access Control (RBAC) Matrix

Permissions are strictly enforced on every backend route in `dashboard/server.py` (`AuthManager.require_permission`), never solely via frontend UI visibility:

| Capability / Endpoint | `super_admin` (Super Administrator) | `security_admin` (Security Administrator) | `security_analyst` (Security Analyst) | `viewer` (Read-Only Viewer) |
|---|:---:|:---:|:---:|:---:|
| Read Metrics, Alerts, Dataset, Models, Incidents (`GET /api/metrics`, `/api/alerts`, `/api/dataset`, `/api/models`, `/api/incidents`) | Allow | Allow | Allow | Allow |
| Run Scenarios & Ingest Telemetry (`POST /api/simulate`, `POST /api/events`) | Allow (auto-mitigates) | Allow (auto-mitigates) | Allow (`PENDING_ADMIN_APPROVAL` on anomalies) | **403** |
| Investigate & Update Incident Status (`POST /api/incidents/update`) | Allow | Allow | Allow | **403** |
| Execute Kubernetes Containment / Rollback (`POST /api/mitigate`) | Allow | Allow | **403** | **403** |
| View Security & Auth Audit Logs (`GET /api/audit-logs`) | Allow | Allow | **403** | **403** |
| Manage Users, Roles, Active Sessions & Reset Tokens (`GET /api/users`, `POST /api/users*`) | Allow | **403** | **403** | **403** |

---

## 3. Secure First-Run Administrator Initialization

**No default accounts or hardcoded passwords exist anywhere in source code.** Initialize your first `Super Administrator` using any of the three supported workflows:

### Option A — Interactive CLI Provisioning (Recommended)
```bash
python main.py init-admin --username secops_admin --email admin@org.local
# Prompts interactively with masked terminal input (getpass)
```

### Option B — Headless Environment Provisioning (CI / Containers)
```powershell
$env:EBPF_GNN_ADMIN_USERNAME = "secops_admin"
$env:EBPF_GNN_ADMIN_EMAIL    = "admin@org.local"
$env:EBPF_GNN_ADMIN_PASSWORD = "<generate-strong-12plus-char-password>"
$env:EBPF_GNN_SECRET_KEY     = "<optional-64-char-hex-hmac-secret>"
python -u main.py dashboard --host 127.0.0.1 --port 8080
```

### Option C — One-Time Web Setup Portal
Launch `python -u main.py dashboard` with an empty auth database and open `http://127.0.0.1:8080/`. The UI automatically displays the **First-Run Administrator Setup** form (`/api/auth/setup`). As soon as the first `Super Administrator` is created, `/api/auth/setup` permanently returns `403 Forbidden`.

---

## 4. Local Demonstration User Setup Procedure

When preparing a live demonstration (for example, showing role differences across `Super Administrator`, `Security Administrator`, `Security Analyst`, and `Read-Only Viewer`):

1. Initialize the primary `Super Administrator` using Option A, B, or C with a freshly generated password chosen at demo time.
2. Sign in to `http://127.0.0.1:8080/`, open **Administration -> User & Access Control**, and create temporary local demo accounts (e.g. an Analyst and a Read-Only Viewer) using fresh unique passwords generated specifically for your demo session.
3. Demonstrate:
   - Live scenario simulation (`Nginx`, `Dirty Pipe`), Provenance DAG rendering, and Incident Investigation (`INVESTIGATING` -> `CONTAINED`) as Analyst/Admin.
   - Sign out (`Profile Menu -> Sign Out`), sign in as the Read-Only Viewer, and verify the backend-enforced Read-Only state (disabled simulations, hidden admin panel, and `403 Forbidden` if calling protected endpoints directly).
4. After the demonstration, deactivate or clean up the temporary local demo SQLite database (`data/soc_auth.db`).

---

## 5. REST API Reference Summary

| Method & Route | Auth / Permission Required | Purpose |
|---|---|---|
| `GET /api/health` | Public (minimal) / Auth (full) | Public: `status`, `auth_required`, `needs_initial_setup`; Authenticated: model, eBPF & K8s diagnostics |
| `POST /api/auth/setup` | Pre-auth (`needs_initial_setup=true` only) | One-time Super Administrator creation |
| `POST /api/auth/login` | Pre-auth (Rate-limited + per-IP-account throttled) | Authenticate with Argon2id (constant-time dummy verify), issue `HttpOnly` cookie & CSRF token |
| `POST /api/auth/logout` | Authenticated + CSRF | Revoke current session server-side and clear cookie |
| `GET /api/auth/me` | Authenticated | Return active user identity, permissions, and volatile CSRF token |
| `POST /api/auth/change-password` | Authenticated + CSRF | Rotate own password & revoke other active sessions |
| `POST /api/auth/reset-request` / `reset-confirm` | Pre-auth (IP rate-limited) | Log reset request (5 req / 300s / IP) / apply admin-issued one-time reset token |
| `GET /api/metrics`, `/api/alerts`, `/api/dataset`, `/api/models`, `/api/incidents` | `soc:read` | Runtime metrics, alerts, corpus metadata, v1/v3 models, incidents |
| `POST /api/simulate` | `soc:simulate` + CSRF | Execute one of 8 synthetic workload/escape scenarios (`GET` returns `405`) |
| `POST /api/events` | `soc:ingest` + CSRF | Ingest custom kernel-schema syscall batch (`<=500` events) |
| `POST /api/incidents/update` | `soc:triage` + CSRF | Update alert investigation status & analyst notes |
| `POST /api/mitigate` | `soc:mitigate` + CSRF | Execute dry-run containment (`QUARANTINE_ISOLATE`, `QUARANTINE_AND_EVICT`, `ALERT_ONLY`, `rollback`) |
| `GET /api/audit-logs` | `audit:read` | Security audit events, login history & K8s audit log |
| `GET /api/users`, `POST /api/users*` | `users:manage` / `sessions:revoke` + CSRF | User CRUD, role assignment, deactivation, session revocation & reset token issuance |
