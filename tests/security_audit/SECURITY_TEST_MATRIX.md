# Security Audit & Remediation Test Coverage Matrix

**Audit Baseline Commit:** `8689d8d127ef8712e086f2759051f2221643c899`  
**Remediated Test Suite:** `tests/security_audit/test_adversarial_security.py` (`10` tests, all passing) + `tests/` (`53` production tests, all passing — **`63/63` total passing**)

| Attack Scenario | OWASP Category | Test Location | Remediation Verification Outcome |
|---|---|---|---|
| Concurrent `/api/auth/setup` Admin Race | A07 / ASVS V2.1 | `test_01_concurrent_first_run_setup_race` | **PASS:** Strictly `1` `201`, `9` `403`. |
| Session Fixation via Pre-Auth Cookie | A07 / ASVS V3.2 | `test_02_session_fixation_and_sqli_resistance` | **PASS:** Pre-set `Cookie` yields `401`; login mints fresh SID. |
| SQL Injection in Auth & Lookup Parameters | A03 / ASVS V5.3 | `test_02_session_fixation_and_sqli_resistance` | **PASS:** Parameterized SQLite queries reject payloads `400`/`401`. |
| Vertical RBAC Bypass (`security_analyst` -> Mitigation) | A01 / ASVS V4.1 | `test_03_remediated_rbac_mitigation_boundary` | **REMEDIATED & PASS:** `VULN-01` fixed at HTTP + `execute_mitigation` boundary (`PENDING_ADMIN_APPROVAL` for `security_analyst`; `MITIGATED` for `security_admin+`). |
| State-Changing `GET /api/simulate` (CSRF + Rate Bypass) | A01 / A05 / ASVS V4.2 | `test_04_remediated_simulate_requires_post_csrf_and_ratelimit` | **REMEDIATED & PASS:** `VULN-02` fixed (`GET` -> `405`; `POST` requires CSRF + rate limit `429`). |
| Account Enumeration & Timing Side-Channel | A07 / ASVS V2.2 | `test_05_remediated_account_enumeration_lockout_dos_and_timing` | **REMEDIATED & PASS:** `VULN-03` fixed (uniform `401` + dummy Argon2id verify; timing parity `< 2.5x`). |
| Remote Account Lockout DoS | A07 / ASVS V2.2 | `test_05_remediated_account_enumeration_lockout_dos_and_timing` | **REMEDIATED & PASS:** `VULN-04` fixed (per-(IP, account) bounded throttle; distinct IP admin login succeeds `200`). |
| Unhandled Query Param `limit` Exception (`ValueError`) | A05 / ASVS V7.4 | `test_06_remediated_audit_limit_bearer_ratelimit_and_reset_flood` | **REMEDIATED & PASS:** `VULN-05` fixed (malformed/out-of-range `limit` returns structured `400` JSON). |
| Unthrottled Bearer Token Brute-Force | A07 / ASVS V2.2 | `test_06_remediated_audit_limit_bearer_ratelimit_and_reset_flood` | **REMEDIATED & PASS:** `VULN-06` fixed (`check_rate_limit` runs pre-auth in `do_POST` -> `429`). |
| Unthrottled `/api/auth/reset-request` DB Flood | A04 / ASVS V2.5 | `test_06_remediated_audit_limit_bearer_ratelimit_and_reset_flood` | **REMEDIATED & PASS:** `VULN-07` fixed (5 req / 300s / IP -> `429`, expired/duplicate cleanup). |
| Unsafe DOM `innerHTML`, CSP `'unsafe-inline'`, XSS | A03 / A08 / ASVS V5.3 | `test_07_remediated_frontend_xss_csp_and_health_disclosure` | **REMEDIATED & PASS:** `VULN-08` fixed (DOM `textContent`, per-response CSP nonce, zero inline handlers, pinned `vis-network@9.1.9`, Chromium `<script>alert(1)</script>` verified harmless). |
| Pre-Auth `/api/health` Metadata Disclosure | A01 / ASVS V14.3 | `test_07_remediated_frontend_xss_csp_and_health_disclosure` | **REMEDIATED & PASS:** `VULN-09` fixed (pre-auth returns 3 minimal fields; full diagnostics require auth). |
| Sensitive Hash / Token Leakage in API Responses | A02 / ASVS V2.4 | `test_07_remediated_frontend_xss_csp_and_health_disclosure` | **PASS:** Zero `$argon2id$` or `token_hash` exposed. |
| One-Time Password Reset Token Replay & Bad JSON | A07 / ASVS V2.5 | `test_08_reset_token_replay_and_malformed_payloads` | **PASS:** Consumed token replay returns `400`; bad JSON / non-object JSON returns `400`. |
| Concurrent Auth & Untrusted `X-Forwarded-For` Spoofing | A07 / ASVS V2.2 | `test_09_concurrent_auth_and_trusted_xff_spoofing_protection` | **PASS:** `X-Forwarded-For` ignored unless peer matches `EBPF_GNN_TRUSTED_PROXIES`; 6 concurrent logins pass `200`. |
| Container Privileges, DaemonSet & Bounded Deps | A05 / A06 | `test_10_container_and_dependency_hardening_checks` | **REMEDIATED & PASS:** `VULN-10` fixed (no `:latest`, no `SYS_ADMIN`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, bounded `requirements.txt`). |
