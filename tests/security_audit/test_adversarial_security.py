"""
Independent Adversarial Security Audit Suite (Read-Only Assessment)
====================================================================
Exercises isolated servers and temporary SQLite databases to verify both:
  - Controls that WORK properly (setup concurrency lock, SQLi resistance,
    CSRF on POSTs, Argon2id hashing, token-replay prevention, session fixation safety)
  - Genuine vulnerabilities/weaknesses discovered during the audit
    (documented with reproducible PoC output without modifying production source code).
"""

from concurrent.futures import ThreadPoolExecutor
import http.cookiejar
import json
import os
import re
import secrets
import sqlite3
import statistics
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from dashboard.server import create_server


def _pw() -> str:
    return f"AuditPw!_{secrets.token_urlsafe(12)}"


class AuditHttpClient:
    def __init__(self, base: str):
        self.base = base
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.csrf = ""

    def call(self, method: str, path: str, payload=None, headers=None, raw=None):
        hdrs = dict(headers or {})
        data = raw
        if payload is not None and raw is None:
            data = json.dumps(payload).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        if method == "POST" and self.csrf and "X-CSRF-Token" not in hdrs:
            hdrs["X-CSRF-Token"] = self.csrf
        req = urllib.request.Request(f"{self.base}{path}", data=data, headers=hdrs, method=method)
        try:
            with self.opener.open(req, timeout=8) as resp:
                txt = resp.read().decode("utf-8", errors="replace")
                parsed = json.loads(txt) if txt.strip().startswith("{") else {"text": txt}
                if isinstance(parsed, dict) and "csrf_token" in parsed:
                    self.csrf = parsed["csrf_token"]
                return resp.status, dict(resp.headers), parsed
        except urllib.error.HTTPError as err:
            txt = err.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(txt)
            except Exception:
                parsed = {"raw": txt}
            return err.code, dict(err.headers), parsed


class TestIndependentSecurityAudit(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls._tmp.name, "audit_main.db")
        cls.server = create_server(host="127.0.0.1", port=0, auth_db_path=cls.db_path, session_ttl_seconds=3600)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

        cls.admin_pw = _pw()
        cls.admin = AuditHttpClient(cls.base)
        code, _, _ = cls.admin.call("POST", "/api/auth/setup", {
            "username": "audit_super",
            "email": "audit_super@soc.local",
            "full_name": "Audit Super Admin",
            "password": cls.admin_pw,
        })
        assert code == 201

        cls.analyst_pw = _pw()
        cls.viewer_pw = _pw()
        assert cls.admin.call("POST", "/api/users", {
            "username": "audit_analyst",
            "email": "audit_analyst@soc.local",
            "role": "security_analyst",
            "password": cls.analyst_pw,
        })[0] == 201
        assert cls.admin.call("POST", "/api/users", {
            "username": "audit_viewer",
            "email": "audit_viewer@soc.local",
            "role": "viewer",
            "password": cls.viewer_pw,
        })[0] == 201

        cls.analyst = AuditHttpClient(cls.base)
        assert cls.analyst.call("POST", "/api/auth/login", {"identifier": "audit_analyst", "password": cls.analyst_pw})[0] == 200
        cls.viewer = AuditHttpClient(cls.base)
        assert cls.viewer.call("POST", "/api/auth/login", {"identifier": "audit_viewer", "password": cls.viewer_pw})[0] == 200

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls._tmp.cleanup()

    def test_01_concurrent_first_run_setup_race(self):
        """Control verification: 10 concurrent threads racing /api/auth/setup yield strictly 1 winner."""
        with tempfile.TemporaryDirectory() as td:
            db_race = os.path.join(td, "race.db")
            srv = create_server(host="127.0.0.1", port=0, auth_db_path=db_race)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            base_r = f"http://127.0.0.1:{srv.server_address[1]}"
            try:
                def attempt(idx):
                    cl = AuditHttpClient(base_r)
                    return cl.call("POST", "/api/auth/setup", {
                        "username": f"racer_{idx}",
                        "email": f"racer_{idx}@soc.local",
                        "password": _pw(),
                    })[0]

                with ThreadPoolExecutor(max_workers=10) as pool:
                    codes = list(pool.map(attempt, range(10)))
                self.assertEqual(codes.count(201), 1, f"Expected exactly one 201 winner, got {codes}")
                self.assertEqual(codes.count(403), 9, f"Expected 9 locked 403 responses, got {codes}")
            finally:
                srv.shutdown()
                srv.server_close()
                from dashboard.server import STATE
                STATE.configure_auth(auth_db_path=self.db_path, session_ttl_seconds=3600)

    def test_02_session_fixation_and_sqli_resistance(self):
        """Verifies arbitrary pre-set session cookie is rejected/replaced and SQLi payloads fail safely."""
        cl = AuditHttpClient(self.base)
        # Attacker supplies an arbitrary fixed cookie
        c_fix, _, _ = cl.call("GET", "/api/metrics", headers={"Cookie": "ebpf_gnn_sid=ATTACKER_FIXED_SID"})
        self.assertEqual(c_fix, 401)

        # Log in with SQLi payloads -> cleanly rejected (400/401), DB intact
        for sqli in ["' OR '1'='1", "audit_super'--", "'; DROP TABLE users;--", "\" OR 1=1--"]:
            c_sq, _, _ = cl.call("POST", "/api/auth/login", {"identifier": sqli, "password": "NotThePassword123!"})
            self.assertIn(c_sq, (400, 401))

        # After real login, session cookie differs from attacker cookie
        c_ok, hdrs, _ = cl.call("POST", "/api/auth/login", {"identifier": "audit_viewer", "password": self.viewer_pw})
        self.assertEqual(c_ok, 200)
        self.assertNotIn("ATTACKER_FIXED_SID", hdrs.get("Set-Cookie", ""))

    def test_03_remediated_rbac_mitigation_boundary(self):
        """
        REMEDIATED VULN-01:
        - security_analyst cannot trigger containment via POST /api/events or POST /api/simulate.
        - Direct internal K8sMitigationController.execute_mitigation enforces actor permissions.
        - security_admin and super_admin can execute containment cleanly.
        """
        # Direct mitigation endpoint enforces 403 for security_analyst
        c_direct, _, _ = self.analyst.call("POST", "/api/mitigate", {
            "pod_name": "victim-prod-pod",
            "namespace": "production",
        })
        self.assertEqual(c_direct, 403)

        # POST /api/events must NOT execute containment as security_analyst
        c_ev, _, body_ev = self.analyst.call("POST", "/api/events", {
            "pod_name": "victim-prod-pod",
            "namespace": "production",
            "events": [{
                "pid": 9910, "ppid": 1, "uid": 0, "gid": 0,
                "cap_effective": 0xFFFFFFFFFFFFFFFF,
                "mnt_ns_id": 4026531840, "event_type": 2, "sub_type": 4026531840,
                "comm": "nsenter", "target_path": "/proc/1/ns/mnt",
            }],
        })
        self.assertEqual(c_ev, 200)
        self.assertTrue(body_ev["is_anomalous"])
        self.assertIsNotNone(body_ev.get("mitigation"))
        self.assertEqual(body_ev["mitigation"]["status"], "PENDING_ADMIN_APPROVAL")
        self.assertFalse(body_ev["mitigation"].get("enforced_on_cluster", False))
        self.assertEqual(body_ev["threat_classification"], "ESCAPED")

        # Direct internal mitigation boundary check
        from daemon.k8s_mitigation import K8sMitigationController
        ctrl = K8sMitigationController(dry_run=True, verbose=False)
        denied = ctrl.execute_mitigation(
            pod_name="victim-prod-pod",
            namespace="production",
            breakout_score=0.99,
            actor_role="security_analyst",
            actor_permissions=["soc:read", "soc:ingest", "soc:triage"],
            require_authorization=True,
        )
        self.assertEqual(denied["status"], "PENDING_ADMIN_APPROVAL")
        self.assertFalse(denied["enforced_on_cluster"])

        allowed = ctrl.execute_mitigation(
            pod_name="victim-prod-pod",
            namespace="production",
            breakout_score=0.99,
            actor_role="security_admin",
            actor_permissions=["soc:read", "soc:mitigate"],
            require_authorization=True,
        )
        self.assertEqual(allowed["status"], "MITIGATED")
        self.assertFalse(allowed["enforced_on_cluster"])  # dry_run simulation

    def test_04_remediated_simulate_requires_post_csrf_and_ratelimit(self):
        """
        REMEDIATED VULN-02:
        - GET /api/simulate is rejected with 405 Method Not Allowed.
        - POST /api/simulate requires valid X-CSRF-Token and is rate-limited.
        """
        c_get, _, _ = self.analyst.call("GET", "/api/simulate?scenario=dirty_pipe")
        self.assertEqual(c_get, 405)

        os.environ["EBPF_GNN_RATE_LIMIT"] = "2"
        from dashboard.server import STATE
        STATE._rate_buckets.clear()
        try:
            codes = [self.analyst.call("POST", "/api/simulate", {"scenario": "dirty_pipe"})[0] for _ in range(5)]
            self.assertEqual(codes[:2], [200, 200])
            self.assertIn(429, codes[2:])
        finally:
            os.environ.pop("EBPF_GNN_RATE_LIMIT", None)
            STATE._rate_buckets.clear()

    def test_05_remediated_account_enumeration_lockout_dos_and_timing(self):
        """
        REMEDIATED VULN-03 & VULN-04:
        - Unknown, inactive, throttled, and wrong-password attempts all return uniform 401.
        - Dummy Argon2id verify eliminates order-of-magnitude timing skew.
        - Attacker IP repeated failures do NOT lock out legitimate admin from a distinct IP.
        """
        target_user = "victim_lock_user"
        target_pw = _pw()
        assert self.admin.call("POST", "/api/users", {
            "username": target_user,
            "email": "victim_lock@soc.local",
            "role": "security_analyst",
            "password": target_pw,
        })[0] == 201

        os.environ["EBPF_GNN_LOGIN_RATE_LIMIT"] = "100"
        os.environ["EBPF_GNN_TRUSTED_PROXIES"] = "127.0.0.1"
        try:
            t_unknown, t_known = [], []
            for _ in range(4):
                t0 = time.perf_counter()
                c_unk, _, unk_body = AuditHttpClient(self.base).call("POST", "/api/auth/login", {"identifier": f"nonexistent_{secrets.token_hex(4)}", "password": "BadPassword123!"})
                t_unknown.append((time.perf_counter() - t0) * 1000.0)
                self.assertEqual(c_unk, 401)

                t1 = time.perf_counter()
                c_kno, _, kno_body = AuditHttpClient(self.base).call("POST", "/api/auth/login", {"identifier": target_user, "password": "BadPassword123!"})
                t_known.append((time.perf_counter() - t1) * 1000.0)
                self.assertEqual(c_kno, 401)
                self.assertEqual(unk_body["error"], kno_body["error"])

            c_5th, _, fifth_body = AuditHttpClient(self.base).call("POST", "/api/auth/login", {"identifier": target_user, "password": "BadPassword123!"})
            self.assertEqual(c_5th, 401)
            self.assertEqual(fifth_body["error"], "Invalid username/email or password")

            c_legit_other_ip, _, _ = AuditHttpClient(self.base).call(
                "POST", "/api/auth/login",
                {"identifier": target_user, "password": target_pw},
                headers={"X-Forwarded-For": "198.51.100.42"},
            )
            self.assertEqual(c_legit_other_ip, 200)

            med_unk = statistics.median(t_unknown)
            med_kno = statistics.median(t_known)
            self.assertLess(med_kno, med_unk * 2.5)
        finally:
            os.environ.pop("EBPF_GNN_LOGIN_RATE_LIMIT", None)
            os.environ.pop("EBPF_GNN_TRUSTED_PROXIES", None)

    def test_06_remediated_audit_limit_bearer_ratelimit_and_reset_flood(self):
        """
        REMEDIATED VULN-05, VULN-06, VULN-07:
        1. Invalid query limit on GET /api/audit-logs returns structured 400 JSON.
        2. Wrong Bearer token guesses on POST /api/mitigate are rate-limited (429).
        3. Unauthenticated POST /api/auth/reset-request is rate-limited (429) and cleans up unused tokens.
        """
        for bad_lim in ["not_an_int", "0", "-5", "99999"]:
            c_lim, _, b_lim = self.admin.call("GET", f"/api/audit-logs?limit={bad_lim}")
            self.assertEqual(c_lim, 400)
            self.assertIn("error", b_lim)

        os.environ["EBPF_GNN_API_TOKEN"] = "AuditTokenSecretValue999!"
        os.environ["EBPF_GNN_RATE_LIMIT"] = "2"
        from dashboard.server import STATE
        STATE._rate_buckets.clear()
        try:
            bearer_codes = []
            for i in range(5):
                c, _, _ = AuditHttpClient(self.base).call(
                    "POST", "/api/mitigate",
                    payload={"pod_name": "p1", "namespace": "default"},
                    headers={"Authorization": f"Bearer wrong-{i}"},
                )
                bearer_codes.append(c)
            self.assertEqual(bearer_codes[:2], [401, 401])
            self.assertEqual(bearer_codes[2:], [429, 429, 429])
        finally:
            os.environ.pop("EBPF_GNN_API_TOKEN", None)
            os.environ.pop("EBPF_GNN_RATE_LIMIT", None)
            STATE._rate_buckets.clear()

        os.environ["EBPF_GNN_RESET_RATE_LIMIT"] = "3"
        STATE.auth._reset_requests.clear()
        try:
            rr_codes = [
                AuditHttpClient(self.base).call("POST", "/api/auth/reset-request", {"identifier": "audit_analyst"})[0]
                for _ in range(6)
            ]
            self.assertEqual(rr_codes[:3], [200, 200, 200])
            self.assertEqual(rr_codes[3:], [429, 429, 429])
            conn = sqlite3.connect(self.db_path)
            cnt = conn.execute("SELECT COUNT(*) FROM password_resets").fetchone()[0]
            conn.close()
            self.assertLessEqual(cnt, 1)
        finally:
            os.environ.pop("EBPF_GNN_RESET_RATE_LIMIT", None)
            STATE.auth._reset_requests.clear()

    def test_07_remediated_frontend_xss_csp_and_health_disclosure(self):
        """
        REMEDIATED VULN-08 & VULN-09:
        - index.html has zero unsafe tr.innerHTML template interpolation and zero inline onclick/onsubmit.
        - CSP removes 'unsafe-inline' from script-src and issues a per-response nonce.
        - Pre-auth /api/health returns minimal fields; authenticated /api/health returns full diagnostics.
        """
        html_path = os.path.join(BASE_DIR, "dashboard", "index.html")
        with open(html_path, "r", encoding="utf-8") as f:
            html = f.read()

        self.assertNotRegex(html, r"tr\.innerHTML\s*=")
        self.assertNotRegex(html, r"\son(click|change|input|submit)\s*=")
        self.assertIn("unpkg.com/vis-network@9.1.9", html)

        c_html, hdrs_html, _ = AuditHttpClient(self.base).call("GET", "/")
        self.assertEqual(c_html, 200)
        csp = hdrs_html.get("Content-Security-Policy", "")
        self.assertIn("script-src 'self' 'nonce-", csp)
        self.assertNotIn("script-src 'self' 'unsafe-inline'", csp)
        self.assertEqual(hdrs_html.get("X-Frame-Options"), "DENY")
        self.assertEqual(hdrs_html.get("X-Content-Type-Options"), "nosniff")

        c_h_anon, _, h_anon = AuditHttpClient(self.base).call("GET", "/api/health")
        self.assertEqual(c_h_anon, 200)
        self.assertEqual(set(h_anon.keys()), {"status", "auth_required", "needs_initial_setup"})

        c_h_auth, _, h_auth = self.admin.call("GET", "/api/health")
        self.assertEqual(c_h_auth, 200)
        self.assertTrue(h_auth["model_loaded"])
        self.assertIn("ebpf_environment", h_auth)

        c_xss, _, xss_body = self.admin.call("POST", "/api/events", {
            "pod_name": "xss-probe-pod",
            "namespace": "production",
            "events": [{
                "pid": 7711, "ppid": 1, "uid": 0, "gid": 0,
                "cap_effective": 0xFFFFFFFFFFFFFFFF,
                "mnt_ns_id": 4026531840, "event_type": 2, "sub_type": 4026531840,
                "comm": "<img src=x>", "target_path": "<script>alert(1)</script>",
            }],
        })
        self.assertEqual(c_xss, 200)
        self.assertEqual(xss_body["events_summary"][0]["target_path"], "<script>alert(1)</script>")

        c_u, _, u_json = self.admin.call("GET", "/api/users")
        self.assertEqual(c_u, 200)
        serialized = json.dumps(u_json)
        self.assertNotIn("$argon2id$", serialized)
        self.assertNotIn("token_hash", serialized)

    def test_08_reset_token_replay_and_malformed_payloads(self):
        """
        Verifies one-time reset token cannot be replayed after single consumption,
        and malformed JSON / negative Content-Length / oversized bodies fail safely.
        """
        u_name = "replay_target"
        pw_old = _pw()
        pw_new = _pw()
        assert self.admin.call("POST", "/api/users", {
            "username": u_name,
            "email": "replay@soc.local",
            "role": "viewer",
            "password": pw_old,
        })[0] == 201

        c_iss, _, tok_res = self.admin.call("POST", "/api/users/reset-token", {"username": u_name})
        self.assertEqual(c_iss, 200)
        tok = tok_res["one_time_token"]

        # First consumption succeeds
        c_ok, _, _ = AuditHttpClient(self.base).call("POST", "/api/auth/reset-confirm", {"token": tok, "new_password": pw_new})
        self.assertEqual(c_ok, 200)

        # Replay of identical token MUST fail 400
        c_rep, _, _ = AuditHttpClient(self.base).call("POST", "/api/auth/reset-confirm", {"token": tok, "new_password": _pw()})
        self.assertEqual(c_rep, 400)

        # Malformed JSON & wrong top-level JSON array type -> 400
        c_bad_json, _, _ = self.admin.call("POST", "/api/events", raw=b"{bad-json", headers={"X-CSRF-Token": self.admin.csrf})
        self.assertEqual(c_bad_json, 400)
        c_arr, _, _ = self.admin.call("POST", "/api/events", raw=b"[1, 2, 3]", headers={"Content-Type": "application/json", "X-CSRF-Token": self.admin.csrf})
        self.assertEqual(c_arr, 400)

    def test_09_concurrent_auth_and_untrusted_xff_spoofing_protection(self):
        """
        Verifies concurrent login requests succeed cleanly under SQLite locking,
        and X-Forwarded-For cannot spoof client IP when EBPF_GNN_TRUSTED_PROXIES is unset.
        """
        os.environ.pop("EBPF_GNN_TRUSTED_PROXIES", None)
        os.environ["EBPF_GNN_LOGIN_RATE_LIMIT"] = "2"
        from dashboard.server import STATE
        STATE.auth._login_attempts.clear()
        try:
            # Spoofing X-Forwarded-For without trusted proxy config still hits rate limit on peer 127.0.0.1
            codes = [
                AuditHttpClient(self.base).call(
                    "POST", "/api/auth/login",
                    {"identifier": "audit_viewer", "password": "WrongPassword123!"},
                    headers={"X-Forwarded-For": f"203.0.113.{i + 10}"},
                )[0]
                for i in range(4)
            ]
            self.assertIn(429, codes)
        finally:
            os.environ.pop("EBPF_GNN_LOGIN_RATE_LIMIT", None)
            STATE.auth._login_attempts.clear()

        # Concurrent valid logins
        results = []
        def _login():
            c, _, _ = AuditHttpClient(self.base).call("POST", "/api/auth/login", {"identifier": "audit_viewer", "password": self.viewer_pw})
            results.append(c)

        threads = [threading.Thread(target=_login) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results, [200] * 6)

    def test_10_container_and_dependency_hardening_checks(self):
        """
        REMEDIATED VULN-10:
        Verifies Kubernetes DaemonSet avoids :latest and SYS_ADMIN, enforces drop ALL + readOnlyRootFilesystem,
        RBAC documents least-privilege Role option, and requirements.txt uses bounded version ranges.
        """
        with open(os.path.join(BASE_DIR, "k8s", "daemonset.yaml"), "r", encoding="utf-8") as f:
            ds = f.read()
        self.assertNotIn(":latest", ds)
        self.assertNotIn("- SYS_ADMIN", ds)
        self.assertIn("allowPrivilegeEscalation: false", ds)
        self.assertIn("readOnlyRootFilesystem: true", ds)
        self.assertIn("- BPF", ds)
        self.assertIn("- PERFMON", ds)

        with open(os.path.join(BASE_DIR, "requirements.txt"), "r", encoding="utf-8") as f:
            reqs = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
        self.assertTrue(all("<" in r for r in reqs), f"Expected upper-bound version pins in requirements.txt: {reqs}")


if __name__ == "__main__":
    unittest.main()
