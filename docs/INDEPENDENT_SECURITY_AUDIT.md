# Independent Comprehensive Security Audit Report — eBPF-GNN

**Repository:** `https://github.com/sajeevnetworksolutions-lgtm/ebpf-gnn-container-escape`  
**Audited Commit SHA:** `8689d8d127ef8712e086f2759051f2221643c899`  
**Remediation Status:** **ALL 10 CONFIRMED FINDINGS REMEDIATED & REGRESSION-TESTED** (see [SECURITY_REMEDIATION_REPORT.md](SECURITY_REMEDIATION_REPORT.md); `63` pytest tests passing + Chromium verification with `0` console errors; live Linux eBPF & live K8s cluster remain blocked by Windows environment).  
**Test Environment:** Windows 11 host (non-root, no Linux >=5.8 kernel / no Kubernetes cluster; isolated temporary SQLite databases)

---

## 1. Executive Security Assessment

The `eBPF-GNN` codebase implements meaningful core security engineering—Argon2id password hashing, HMAC-hashed server-side SQLite sessions, `HttpOnly; SameSite=Strict` cookies, constant-time CSRF token validation on `POST` routes, parameterized SQL queries, atomic setup locking, and Kubernetes protected-namespace safeguards (`kube-system`, `kube-public`, `kube-node-lease`).

However, **an adversarial code and live API audit demonstrates that the platform is NOT ready for production exposure without remediation**. Testing uncovered **1 High-severity** vertical RBAC bypass (an authenticated `security_analyst` denied `POST /api/mitigate` with `403` can trigger `execute_mitigation` implicitly via `POST /api/events`), **6 Medium-severity** flaws (state-changing `GET /api/simulate` bypassing CSRF and rate limits, timing & status-code account enumeration + remote lockout DoS, unhandled `ValueError` crash on malformed query `limit`, unthrottled Bearer brute-force & `/api/auth/reset-request` flooding, plus unsafe `innerHTML` DOM template interpolation with `'unsafe-inline'` CSP and unpinned CDN scripts), and **2 Low-severity** weaknesses.

Note also an architectural discrepancy relative to external documentation summaries: the SOC HTTP service runs on Python's standard library **`ThreadingHTTPServer` / `BaseHTTPRequestHandler`** (`dashboard/server.py`), not FastAPI.

---

## 2. Audited Architecture

- **Authentication & RBAC Core (`dashboard/auth.py`):** SQLite persistence (`data/soc_auth.db`), Argon2id (`time_cost=3`, `memory_cost=65536`, `parallelism=2`), `HMAC-SHA256` token digesting keyed via `EBPF_GNN_SECRET_KEY` or generated `data/.auth_secret`, 4 hierarchical RBAC roles (`super_admin`, `security_admin`, `security_analyst`, `viewer`).
- **HTTP Server & SOC Runtime (`dashboard/server.py`):** `ConcurrentSocHTTPServer(ThreadingHTTPServer)` handling `/`, `/api/health`, `/api/auth/*`, `/api/metrics`, `/api/alerts`, `/api/incidents*`, `/api/dataset`, `/api/models`, `/api/simulate`, `/api/events`, `/api/mitigate`, `/api/audit-logs`, and `/api/users*`.
- **Frontend Console (`dashboard/index.html`):** Light-Mode SPA loading Vis.js from `unpkg.com`, keeping CSRF tokens in JS memory and authenticating via session cookies.
- **Detection, Telemetry & Containment (`daemon/provenance_dag.py`, `daemon/ebpf_collector.py`, `daemon/k8s_mitigation.py`, `gnn_engine/`, `k8s/`):** CO-RE eBPF collector C ABI + Python wrapper, NetworkX causal DAG, GraphSAGE (`v1` and `v3` PyTorch weights loaded with `weights_only=True`), and Kubernetes CoreV1/NetworkingV1 containment (operating in `simulation_dry_run` on Windows).

---

## 3. Attack Surface Inventory

| Surface | Exposure | Auth Mechanism | Privilege Boundary |
|---|---|---|---|
| `GET /`, `/api/health` | Pre-auth | Public | HTML SPA + liveness/setup/OS metadata |
| `POST /api/auth/setup`, `login`, `reset-request`, `reset-confirm` | Pre-auth | None | Bootstrap / credential exchange |
| `GET /api/metrics`, `/alerts`, `/dataset`, `/models`, `/incidents` | Authenticated | Session Cookie / Bearer | `soc:read` (All 4 roles) |
| `GET /api/simulate`, `POST /api/events`, `POST /api/incidents/update` | Authenticated | Cookie (+CSRF on POST) / Bearer | `soc:simulate`, `soc:ingest`, `soc:triage` (`Analyst+`) |
| `POST /api/mitigate` | Authenticated | Cookie+CSRF / Bearer | `soc:mitigate` (`Security Admin+`) |
| `GET /api/audit-logs` | Authenticated | Session Cookie / Bearer | `audit:read` (`Security Admin+`) |
| `GET /api/users`, `POST /api/users*` | Authenticated | Session Cookie+CSRF | `users:manage`, `sessions:revoke` (`Super Admin`) |
| `k8s/daemonset.yaml`, `k8s/rbac.yaml` | Cluster deployment | ServiceAccount + RBAC | Node telemetry & pod/NetworkPolicy mutation |

---

## 4. Authentication Security Audit

- **Verified Strong Controls:**
  - `Argon2id` hashing (`$argon2id$` verified in SQLite) + password strength enforcement (`>=12` chars, `>=3` character classes).
  - First-run setup atomicity: 10 concurrent threads racing `POST /api/auth/setup` (`test_01`) yielded strictly **1** `201` and **9** `403` responses due to `RLock` synchronization.
  - Session fixation blocked: preset `Cookie: ebpf_gnn_sid=...` rejected (`401`), login generates fresh 256-bit `secrets.token_urlsafe(32)`, DB stores only `HMAC-SHA256` digest.
  - Reset-token single use enforced (`test_08`): replaying consumed reset token fails `400`.
- **Discovered Weaknesses:**
  - **VULN-03 (Medium):** Account enumeration via both HTTP status codes (`401` unknown vs `403` inactive vs `423` locked) and Argon2id timing skew (measured `28.67 ms` unknown user vs `338.65 ms` existing user, ~11.8× difference in `test_05`).
  - **VULN-04 (Medium):** Unauthenticated remote lockout DoS — 5 bad guesses lock any known account (including `super_admin`) for `900s` (`test_05`).
  - **VULN-06 & VULN-07 (Medium):** Bearer guessing bypasses rate limiter (`server.py:826-838`), and unauthenticated `/api/auth/reset-request` lacks throttling (`test_06`).

---

## 5. RBAC and Authorization Audit

Backend role enforcement matrix reconstructed directly from `dashboard/auth.py` (`ROLE_PERMISSIONS`) and `dashboard/server.py`:
- Direct route gates enforce `403` properly for `viewer` (`simulate`, `events`, `incidents/update`, `mitigate`, `audit-logs`, `users`), `security_analyst` (`POST /api/mitigate`, `audit-logs`, `users`), and `security_admin` (`users*`), plus `409` protection against demoting/deactivating the last `super_admin`.
- **Confirmed Vertical RBAC Bypass (`VULN-01`, High):** In `dashboard/server.py:285-293` (`SocRuntimeState.evaluate_events`), whenever `POST /api/events` (allowed for `security_analyst`) or `GET /api/simulate` triggers an anomaly (`score >= 0.70`), `execute_mitigation(...)` runs automatically regardless of the caller's `soc:mitigate` permission (`test_03`).

---

## 6. API and Input Security Audit

- **SQL Injection & Malformed JSON:** All SQLite queries use parameterized `?` bindings (`test_02`); malformed JSON, non-object JSON arrays, oversized payloads (`>1 MiB -> 413`), batch limits (`>500 -> 400`), malformed RFC 1123 `pod_name`/`namespace`, and malformed `container_id` reject safely (`test_08` + existing `test_e2e_functional_stress.py`).
- **State-Changing `GET` (`VULN-02`, Medium):** `GET /api/simulate` (`dashboard/server.py:685-718`) performs state mutation, alert creation, and mitigation execution over HTTP `GET` without CSRF header validation or `STATE.check_rate_limit()` throttling (`test_04`).
- **Unhandled Query Parsing Crash (`VULN-05`, Medium):** `GET /api/audit-logs?limit=not_an_int` raises an unhandled `ValueError` at `dashboard/server.py:735`, crashing the worker thread with a `socketserver` traceback (`test_06`).

---

## 7. Browser and Web Security Audit

- **Verified Controls:** `HttpOnly`, `SameSite=Strict`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, volatile in-memory `csrfTokenMemory` (no `localStorage`/`sessionStorage` token storage), and logout DOM cleanup (`enterAuthPortal`).
- **Confirmed Gaps (`VULN-08`, Medium):**
  - `dashboard/index.html:1846-1857` (`renderAlertsTable`) builds table cells via template-literal `tr.innerHTML = ...` interpolating `${a.pod_name}`, `${a.namespace}`, `${a.scenario}`, `${a.mitre_name}`, `${a.policy}`, and `${invSt}` rather than `.textContent`.
  - `Content-Security-Policy` in `dashboard/server.py:406-416` permits `script-src 'self' 'unsafe-inline' https://unpkg.com`, weakening XSS defense-in-depth.
  - External Vis.js script (`dashboard/index.html:8`) loads from `https://unpkg.com/vis-network/standalone/umd/vis-network.min.js` unpinned and without a Subresource Integrity (`integrity`) attribute.
  - Plaintext HTTP loopback binding lacks automatic TLS termination (`Secure` cookie requires `EBPF_GNN_COOKIE_SECURE=1` / reverse proxy).

---

## 8. Database and Secrets Audit

- **Git History & File Hygiene:** Scanning all Git commits (`git log -p --all`) found `0` private keys, `0` GitHub/AWS/Slack token matches, and `0` historically committed `.db` or `.auth_secret` files. `.gitignore` excludes `*.db`, `data/*.db`, and `data/.auth_secret`.
- **SQLite & Key Management:** Passwords use Argon2id; session and reset tokens store only `HMAC-SHA256` digests. Database connection lifecycle uses explicit `commit()` + `close()` inside `_db()`.
- **Local Secret Permissions Gap (`VULN-09`, Low):** On Windows, `os.chmod(secret_path, 0o600)` in `dashboard/auth.py:124` does not restrict multi-user NTFS ACLs on `data/.auth_secret` or `data/soc_auth.db`.

---

## 9. Dependency & Infrastructure Configuration Audit

- **Scanner Limitation (Explicit):** Local environments lack `pip-audit`, `safety`, `bandit`, `semgrep`, and `trivy` (`shutil.which` returned `None` for all 5), and sandboxed network restrictions prevent live CVE database lookups. Thus, third-party CVE status of installed packages (e.g., `torch`, `numpy`, `argon2-cffi`, `scikit-learn`, `xgboost`, `vis-network`) is **unverified against online advisory feeds**.
- **Manifest Gaps (`VULN-10`, Low):**
  - `requirements.txt` uses unpinned `>=` minimum bounds without upper bounds or hash locks (`--require-hashes`).
  - `k8s/daemonset.yaml` specifies mutable `:latest` image tag (`antigravity/ebpf-gnn:latest`), `hostPID: true`, `hostNetwork: true`, `CAP_SYS_ADMIN` (in addition to `CAP_BPF`/`CAP_PERFMON`), and bidirectional `/sys/fs/bpf` mount propagation.

---

## 10. Confirmed Vulnerabilities

| ID | Severity | Component | Summary & Verified Evidence |
|---|---|---|---|
| **VULN-01** | **High** | `dashboard/server.py` (`evaluate_events:285-293`) | Vertical RBAC bypass: `security_analyst` gets `403` on `/api/mitigate` yet triggers `execute_mitigation` (`MITIGATED`) via `POST /api/events` (`test_03`). |
| **VULN-02** | **Medium** | `dashboard/server.py` (`do_GET:685-718`) | State-mutating `GET /api/simulate` creates alerts & triggers mitigation with no CSRF check and no `check_rate_limit()` throttling (`test_04`). |
| **VULN-03** | **Medium** | `dashboard/auth.py` (`authenticate:450-496`) | Account enumeration via distinct HTTP status (`401`/`403`/`423`) and timing side-channel (`28.67 ms` unknown vs `338.65 ms` valid in `test_05`). |
| **VULN-04** | **Medium** | `dashboard/auth.py` (`authenticate:482-495`) | Remote account lockout DoS: `5` invalid password attempts lock victim accounts (including admins) for `900s` (`test_05`). |
| **VULN-05** | **Medium** | `dashboard/server.py` (`do_GET:735`) | Unhandled `ValueError` on non-integer `/api/audit-logs?limit=...` crashes request handler thread (`test_06`). |
| **VULN-06** | **Medium** | `dashboard/server.py` (`do_POST:825-838`) | Rate limiter executes *after* `_authenticate_request()`, leaving Bearer token brute-force unthrottled; IP rate buckets also lack max-key eviction (`test_06`). |
| **VULN-07** | **Medium** | `dashboard/auth.py` (`create_password_reset_token`), `server.py:798` | Unthrottled `POST /api/auth/reset-request` allows unbounded `password_resets` & `audit_logs` DB table growth (`test_06`). |
| **VULN-08** | **Medium** | `dashboard/index.html:1846,8`, `server.py:409` | `renderAlertsTable` interpolates alert fields into `innerHTML`; CSP allows `'unsafe-inline'`; external `unpkg.com` Vis.js lacks SRI hash (`test_07`). |
| **VULN-09** | **Low** | `dashboard/server.py:489-507` & `auth.py:124` | Pre-auth `/api/health` discloses setup state, OS/paths & bearer config; Windows `chmod(0o600)` does not lock NTFS ACLs. |
| **VULN-10** | **Low** | `k8s/daemonset.yaml`, `requirements.txt` | Mutable `:latest` image tag, `CAP_SYS_ADMIN` in DaemonSet, unpinned dependency bounds. |

---

## 11. Potential Vulnerabilities Requiring Further Verification

1. **Multi-Proxy Spoofing if Deployed Behind Reverse Proxy:** Currently `_client_ip()` reads `self.client_address[0]`. Deploying behind an ingress/LB without trusted proxy header handling causes all clients to share one rate-limit bucket (amplifying shared lockout DoS); conversely, trusting unvalidated `X-Forwarded-For` would allow rate-limit bypass.
2. **Real Linux eBPF Kernel & C Shim Memory Safety (`ebpf/`):** Compiled C ringbuf callbacks and `collector_shim.c` were not fuzzed or executed inside a live Linux >=5.8 kernel environment (`check_ebpf_environment()` returns unsupported on Windows).
3. **Live Kubernetes RBAC Blast Radius (`k8s/rbac.yaml`):** `ClusterRole` grants cluster-wide `pods` `patch`/`delete` and `networkpolicies` `create`/`patch`/`delete`; non-protected namespace safeguards exist in Python (`PROTECTED_NAMESPACES`), not via Kubernetes admission/namespace-scoped Roles.

---

## 12. Security Test Results

- **New Isolated Security Audit Suite (`tests/security_audit/test_adversarial_security.py`):** **`8 passed`** (confirming concurrency lock, session fixation safety, SQLi rejection, reset-token replay protection, malformed JSON handling, and proving reproducible PoCs for `VULN-01` through `VULN-08`).
- **Existing Test Suite (`python -m pytest -v --ignore=tests/security_audit`):** **`53 passed`** across all 9 existing test files (run completely untouched).

---

## 13. OWASP Mapping (Top 10:2021 & ASVS 4.0)

- **A01 Broken Access Control / ASVS V4:** `VULN-01`, `VULN-02`, `VULN-09`
- **A03 Injection / ASVS V5:** `VULN-08` (DOM `innerHTML` sink; SQLi verified resistant)
- **A04 Insecure Design / ASVS V2:** `VULN-04`, `VULN-07`
- **A05 Security Misconfiguration / ASVS V7, V14:** `VULN-05`, `VULN-08`, `VULN-09`, `VULN-10`
- **A07 Identification & Authentication Failures / ASVS V2, V3:** `VULN-03`, `VULN-06`
- **A08 Software & Data Integrity Failures:** `VULN-08` (external CDN script without SRI hash), `VULN-10` (unpinned `:latest` & dependencies)

---

## 14. Risk Prioritization

1. **Immediate (P0):** Fix `VULN-01` (decouple detection scoring from automatic containment execution unless caller holds `soc:mitigate` or trusted internal kernel daemon policy explicitly authorizes automated enforcement).
2. **High Priority (P1):** Fix `VULN-02` (move `/api/simulate` to `POST` with CSRF + rate limit), `VULN-05` (validate `limit` query param with `400`), `VULN-06`/`VULN-07` (pre-auth IP throttling across Bearer attempts and `/api/auth/reset-request` + bounded LRU buckets), `VULN-08` (replace `tr.innerHTML` with DOM `.textContent`, vendor Vis.js locally or add SRI + tighten CSP).
3. **Standard Hardening (P2):** Fix `VULN-03`/`VULN-04` (dummy Argon2id verify on unknown users, uniform `401` login response for inactive/locked/invalid credentials, progressive backoff/IP-scoped throttling instead of full account DoS), `VULN-09` (minimal public `/api/health`, NTFS ACL hardening), `VULN-10` (digest-pinned image & dependency lockfile).

---

## 15. Recommended Remediation Plan

1. **Gated Containment (`dashboard/server.py`):** Pass `allow_mitigation=user_has_perm("soc:mitigate")` into `STATE.evaluate_events()`, or return `"mitigation": {"status": "REQUIRES_SECURITY_ADMIN_APPROVAL"}` when triggered by an Analyst.
2. **HTTP Method & Input Hygiene (`dashboard/server.py`):** Convert `/api/simulate` to `POST` requiring `X-CSRF-Token` + `check_rate_limit()`; wrap `query["limit"]` in `try/except ValueError` returning HTTP `400`; apply rate limiting *before* Bearer comparison and bound rate-limit dicts with an eviction cap.
3. **Constant-Time Auth & Enumeration Defense (`dashboard/auth.py`):** Perform a dummy `self._ph.verify(DUMMY_ARGON2_HASH, password)` whenever `row is None`; return uniform `401 Invalid credentials` for unknown, inactive, and locked states; add per-IP throttling on `/api/auth/reset-request`.
4. **XSS & Supply-Chain Defense (`dashboard/index.html`, `server.py`):** Refactor `renderAlertsTable` to `document.createElement` + `.textContent`; vendor `vis-network.min.js` inside `dashboard/static/` (eliminating external CDN + removing external `script-src`) and refactor inline event handlers toward external JS module to remove `'unsafe-inline'`.

---

## 16. Production Deployment Security Checklist

- [ ] Remediate `VULN-01` through `VULN-08`.
- [ ] Terminate TLS via hardened reverse proxy (Nginx/Envoy) and enforce `EBPF_GNN_COOKIE_SECURE=1`.
- [ ] Provide strong 256-bit `EBPF_GNN_SECRET_KEY` and `EBPF_GNN_API_TOKEN` via Kubernetes `Secret` / KMS (not env literals in manifests).
- [ ] Replace `k8s/daemonset.yaml` `:latest` image tag with immutable SHA256 digest and scope `CAP_SYS_ADMIN` down to `CAP_BPF`/`CAP_PERFMON` on kernel >=5.8.
- [ ] Run online `pip-audit` and `bandit` / Trivy container image scans in CI.
- [ ] Execute live Linux kernel eBPF ringbuf verification and isolated Minikube/kind cluster containment validation.

---

## 17. Explicitly Unverified Security Areas

1. Live dependency CVE scanning (`pip-audit`, `safety`, `bandit`, `semgrep`, `trivy` unavailable locally/offline).
2. Live Linux kernel >=5.8 eBPF CO-RE verifier safety, C pointer bounds in `ebpf/collector_shim.c`, and ringbuf flood stability on Linux.
3. Real Kubernetes API containment latency, RBAC least-privilege testing, and pod NetworkPolicy enforcement against a live Kubernetes cluster.
4. Full multi-browser manual clickjacking / TLS HSTS validation behind an HTTPS reverse proxy.
