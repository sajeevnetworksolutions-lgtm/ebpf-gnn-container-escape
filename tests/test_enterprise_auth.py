"""
Enterprise Authentication, Argon2id, Session Expiration, CSRF, Rate-Limiting & RBAC Tests.
Verifies fail-closed backend enforcement across all 4 user roles:
  - super_admin
  - security_admin
  - security_analyst
  - viewer
"""

import http.cookiejar
import json
import os
import secrets
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from dashboard.auth import AuthManager
from dashboard.server import create_server


def _gen_pw() -> str:
    return f"SocTest!_{secrets.token_urlsafe(12)}"


class HttpSessionClient:
    """Minimal HTTP client tracking session cookies and CSRF tokens without localStorage."""

    def __init__(self, base_url: str):
        self.base = base_url
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.csrf_token = ""

    def request(self, method: str, path: str, payload=None, extra_headers=None):
        headers = dict(extra_headers or {})
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        if method == "POST" and self.csrf_token and "X-CSRF-Token" not in headers:
            headers["X-CSRF-Token"] = self.csrf_token
        req = urllib.request.Request(f"{self.base}{path}", data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=8) as resp:
                raw = resp.read().decode("utf-8")
                parsed = json.loads(raw) if raw else {}
                if "csrf_token" in parsed:
                    self.csrf_token = parsed["csrf_token"]
                return resp.status, dict(resp.headers), parsed
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8")
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = {"raw": raw}
            return err.code, dict(err.headers), parsed


class TestEnterpriseAuthAndRBAC(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls._tmp.name, "enterprise_auth.db")
        cls.server = create_server(host="127.0.0.1", port=0, auth_db_path=cls.db_path, session_ttl_seconds=3600)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

        # Create first super_admin via /api/auth/setup
        cls.admin_pw = _gen_pw()
        cls.admin_client = HttpSessionClient(cls.base)
        code, hdrs, body = cls.admin_client.request("POST", "/api/auth/setup", {
            "username": "root_sec_admin",
            "email": "root_sec_admin@soc.local",
            "full_name": "Root Security Admin",
            "password": cls.admin_pw,
        })
        assert code == 201, f"Initial setup failed: {code} {body}"
        cls.setup_cookie_hdr = hdrs.get("Set-Cookie", "")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls._tmp.cleanup()

    def test_01_setup_locks_after_first_admin_and_argon2id_used(self):
        # Cookie flags must be HttpOnly + SameSite=Strict
        self.assertIn("HttpOnly", self.setup_cookie_hdr)
        self.assertIn("SameSite=Strict", self.setup_cookie_hdr)

        # Second attempt to hit /api/auth/setup must fail 403 permanently
        anon = HttpSessionClient(self.base)
        code, _, _ = anon.request("POST", "/api/auth/setup", {
            "username": "rogue",
            "email": "rogue@soc.local",
            "password": _gen_pw(),
        })
        self.assertEqual(code, 403)

        # Verify Argon2id hash prefix & no plaintext session tokens stored in SQLite
        conn = sqlite3.connect(self.db_path)
        pw_hash = conn.execute("SELECT password_hash FROM users WHERE username = 'root_sec_admin'").fetchone()[0]
        self.assertTrue(pw_hash.startswith("$argon2id$"))
        raw_sid = list(self.admin_client.cj)[0].value
        stored_hashes = [r[0] for r in conn.execute("SELECT token_hash FROM sessions").fetchall()]
        self.assertNotIn(raw_sid, stored_hashes)
        conn.close()

    def test_02_unauthenticated_endpoints_fail_closed_401(self):
        anon = HttpSessionClient(self.base)
        # /api/health stays accessible with auth metadata
        c_h, _, h_body = anon.request("GET", "/api/health")
        self.assertEqual(c_h, 200)
        self.assertTrue(h_body["auth_required"])
        self.assertFalse(h_body["needs_initial_setup"])

        for ep in ["/api/metrics", "/api/alerts", "/api/dataset", "/api/models", "/api/incidents", "/api/users", "/api/audit-logs", "/api/simulate?scenario=nginx"]:
            c, _, _ = anon.request("GET", ep)
            self.assertEqual(c, 401, f"GET {ep} must return 401 unauthenticated")

        for ep, body in [
            ("/api/events", {"pod_name": "p1", "events": [{"pid": 1, "event_type": 1}]}),
            ("/api/mitigate", {"pod_name": "p1", "namespace": "default"}),
            ("/api/users", {"username": "x", "email": "x@a.io", "password": _gen_pw()}),
            ("/api/incidents/update", {"alert_id": 1, "investigation_status": "RESOLVED"}),
        ]:
            c, _, _ = anon.request("POST", ep, body)
            self.assertEqual(c, 401, f"POST {ep} must return 401 unauthenticated")

    def test_03_csrf_protection_and_logout_invalidation(self):
        pw = _gen_pw()
        code, _, _ = self.admin_client.request("POST", "/api/users", {
            "username": "csrf_tester",
            "email": "csrf@soc.local",
            "role": "security_admin",
            "password": pw,
        })
        self.assertEqual(code, 201)

        cli = HttpSessionClient(self.base)
        c_log, _, _ = cli.request("POST", "/api/auth/login", {"identifier": "csrf@soc.local", "password": pw})
        self.assertEqual(c_log, 200)

        # POST with cookie but invalid/missing CSRF header must fail 403
        saved_csrf = cli.csrf_token
        cli.csrf_token = "invalid-csrf-token"
        c_bad_csrf, _, _ = cli.request("POST", "/api/mitigate", {"pod_name": "web-pod", "namespace": "production"})
        self.assertEqual(c_bad_csrf, 403)

        # Valid CSRF succeeds
        cli.csrf_token = saved_csrf
        c_ok, _, _ = cli.request("POST", "/api/mitigate", {"pod_name": "web-pod", "namespace": "production"})
        self.assertEqual(c_ok, 200)

        # Logout invalidates server-side session immediately
        c_out, hdrs_out, _ = cli.request("POST", "/api/auth/logout", {})
        self.assertEqual(c_out, 200)
        self.assertIn("Max-Age=0", hdrs_out.get("Set-Cookie", ""))
        c_me, _, _ = cli.request("GET", "/api/auth/me")
        self.assertEqual(c_me, 401)

    def test_04_rbac_matrix_enforced_across_all_four_roles(self):
        pws = {r: _gen_pw() for r in ["security_admin", "security_analyst", "viewer"]}
        created_ids = {}
        for role, pw in pws.items():
            c, _, res = self.admin_client.request("POST", "/api/users", {
                "username": f"user_{role}",
                "email": f"{role}@soc.local",
                "full_name": f"Test {role}",
                "role": role,
                "password": pw,
            })
            self.assertEqual(c, 201)
            created_ids[role] = res["user"]["id"]

        clients = {}
        for role, pw in pws.items():
            cl = HttpSessionClient(self.base)
            c, _, _ = cl.request("POST", "/api/auth/login", {"identifier": f"user_{role}", "password": pw})
            self.assertEqual(c, 200)
            clients[role] = cl

        # Trigger one alert as security_analyst so incidents exist for triage test
        c_sim_a, _, sim_body = clients["security_analyst"].request("POST", "/api/simulate", {"scenario": "dirty_pipe"})
        self.assertEqual(c_sim_a, 200)
        self.assertEqual(sim_body["mitigation"]["status"], "PENDING_ADMIN_APPROVAL")
        c_alerts, _, alerts_body = clients["viewer"].request("GET", "/api/alerts")
        self.assertEqual(c_alerts, 200)
        alert_id = alerts_body["alerts"][0]["id"]

        # 1) Viewer: read allowed, simulate/ingest/triage/mitigate/audit/users FORBIDDEN (403)
        self.assertEqual(clients["viewer"].request("GET", "/api/metrics")[0], 200)
        self.assertEqual(clients["viewer"].request("POST", "/api/simulate", {"scenario": "nginx"})[0], 403)
        self.assertEqual(clients["viewer"].request("POST", "/api/events", {"pod_name": "p1", "events": [{"pid": 2, "event_type": 1}]})[0], 403)
        self.assertEqual(clients["viewer"].request("POST", "/api/incidents/update", {"alert_id": alert_id, "investigation_status": "RESOLVED"})[0], 403)
        self.assertEqual(clients["viewer"].request("POST", "/api/mitigate", {"pod_name": "p1", "namespace": "default"})[0], 403)
        self.assertEqual(clients["viewer"].request("GET", "/api/audit-logs")[0], 403)
        self.assertEqual(clients["viewer"].request("GET", "/api/users")[0], 403)

        # 2) Security Analyst: simulate/ingest/triage allowed, mitigate/audit/users FORBIDDEN (403)
        self.assertEqual(clients["security_analyst"].request("POST", "/api/incidents/update", {
            "alert_id": alert_id, "investigation_status": "INVESTIGATING", "analyst_notes": "Checking pod ancestry"
        })[0], 200)
        self.assertEqual(clients["security_analyst"].request("POST", "/api/mitigate", {"pod_name": "p1", "namespace": "default"})[0], 403)
        self.assertEqual(clients["security_analyst"].request("GET", "/api/audit-logs")[0], 403)
        self.assertEqual(clients["security_analyst"].request("GET", "/api/users")[0], 403)

        # 3) Security Admin: mitigate + audit allowed, user management FORBIDDEN (403)
        self.assertEqual(clients["security_admin"].request("POST", "/api/mitigate", {"pod_name": "p1", "namespace": "default"})[0], 200)
        self.assertEqual(clients["security_admin"].request("GET", "/api/audit-logs")[0], 200)
        self.assertEqual(clients["security_admin"].request("GET", "/api/users")[0], 403)
        self.assertEqual(clients["security_admin"].request("POST", "/api/users/update", {"user_id": created_ids["viewer"], "role": "super_admin"})[0], 403)

        # 4) Super Admin: deactivate viewer -> active viewer session invalidated immediately!
        c_deact, _, _ = self.admin_client.request("POST", "/api/users/update", {
            "user_id": created_ids["viewer"],
            "is_active": False,
        })
        self.assertEqual(c_deact, 200)
        self.assertEqual(clients["viewer"].request("GET", "/api/metrics")[0], 401)
        # Deactivated user cannot log back in (uniform 401 prevents account enumeration)
        c_rel, _, _ = HttpSessionClient(self.base).request("POST", "/api/auth/login", {"identifier": "user_viewer", "password": pws["viewer"]})
        self.assertEqual(c_rel, 401)

    def test_05_password_change_and_one_time_reset_workflow(self):
        pw1 = _gen_pw()
        pw2 = _gen_pw()
        pw3 = _gen_pw()
        c, _, res = self.admin_client.request("POST", "/api/users", {
            "username": "pw_rot_user",
            "email": "pwrot@soc.local",
            "role": "security_analyst",
            "password": pw1,
        })
        self.assertEqual(c, 201)
        uid = res["user"]["id"]

        cli1 = HttpSessionClient(self.base)
        cli2 = HttpSessionClient(self.base)
        self.assertEqual(cli1.request("POST", "/api/auth/login", {"identifier": "pw_rot_user", "password": pw1})[0], 200)
        self.assertEqual(cli2.request("POST", "/api/auth/login", {"identifier": "pw_rot_user", "password": pw1})[0], 200)

        # Change password from cli1 -> cli1 stays valid, cli2 is revoked!
        self.assertEqual(cli1.request("POST", "/api/auth/change-password", {"current_password": pw1, "new_password": pw2})[0], 200)
        self.assertEqual(cli1.request("GET", "/api/auth/me")[0], 200)
        self.assertEqual(cli2.request("GET", "/api/auth/me")[0], 401)

        # Super Admin issues one-time reset token -> user confirms -> logs in with pw3
        c_tok, _, tok_body = self.admin_client.request("POST", "/api/users/reset-token", {"username": "pw_rot_user"})
        self.assertEqual(c_tok, 200)
        one_time_tok = tok_body["one_time_token"]

        c_conf, _, _ = HttpSessionClient(self.base).request("POST", "/api/auth/reset-confirm", {
            "token": one_time_tok,
            "new_password": pw3,
        })
        self.assertEqual(c_conf, 200)
        # Reusing token must fail 400
        self.assertEqual(HttpSessionClient(self.base).request("POST", "/api/auth/reset-confirm", {
            "token": one_time_tok, "new_password": _gen_pw()
        })[0], 400)
        # Login with pw3 succeeds
        self.assertEqual(HttpSessionClient(self.base).request("POST", "/api/auth/login", {"identifier": "pw_rot_user", "password": pw3})[0], 200)
        # Also verify cannot deactivate last active super_admin
        me_id = self.admin_client.request("GET", "/api/auth/me")[2]["user"]["id"]
        c_last, _, _ = self.admin_client.request("POST", "/api/users/update", {"user_id": me_id, "is_active": False})
        self.assertEqual(c_last, 409)
        self.assertGreater(uid, 0)

    def test_06_lockout_rate_limiting_and_session_expiration(self):
        # Short-TTL auth server for deterministic session expiration + lockout test
        with tempfile.TemporaryDirectory() as tmp2:
            short_db = os.path.join(tmp2, "short_ttl.db")
            srv = create_server(host="127.0.0.1", port=0, auth_db_path=short_db, session_ttl_seconds=1)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            base2 = f"http://127.0.0.1:{srv.server_address[1]}"
            try:
                adm = HttpSessionClient(base2)
                pw = _gen_pw()
                self.assertEqual(adm.request("POST", "/api/auth/setup", {
                    "username": "ttl_admin", "email": "ttl@soc.local", "password": pw
                })[0], 201)
                self.assertEqual(adm.request("GET", "/api/auth/me")[0], 200)
                time.sleep(1.25)
                self.assertEqual(adm.request("GET", "/api/auth/me")[0], 401)

                # Brute-force 5 failures -> uniform 401 externally (no 423 enumeration) + per-(IP, account) throttle
                os.environ["EBPF_GNN_LOGIN_RATE_LIMIT"] = "50"
                try:
                    for i in range(4):
                        c, _, _ = HttpSessionClient(base2).request("POST", "/api/auth/login", {"identifier": "ttl_admin", "password": "WrongPassword123!"})
                        self.assertEqual(c, 401)
                    c_lock, _, _ = HttpSessionClient(base2).request("POST", "/api/auth/login", {"identifier": "ttl_admin", "password": "WrongPassword123!"})
                    self.assertEqual(c_lock, 401)
                    # Even after 5 failures from 127.0.0.1, valid login from 127.0.0.1 is throttled (401),
                    # while a legitimate admin from a distinct IP is NOT locked out (VULN-04 DoS prevention)
                    c_blocked_same_ip, _, _ = HttpSessionClient(base2).request("POST", "/api/auth/login", {"identifier": "ttl_admin", "password": pw})
                    self.assertEqual(c_blocked_same_ip, 401)
                    from dashboard.server import STATE as SRV_STATE
                    u_diff_ip, _, _, _ = SRV_STATE.auth.authenticate("ttl_admin", pw, ip_address="10.20.30.40")
                    self.assertEqual(u_diff_ip["username"], "ttl_admin")

                    # Rate limit burst -> 429
                    os.environ["EBPF_GNN_LOGIN_RATE_LIMIT"] = "2"
                    codes = [
                        HttpSessionClient(base2).request("POST", "/api/auth/login", {"identifier": "ttl_admin", "password": "WrongPassword123!"})[0]
                        for _ in range(4)
                    ]
                    self.assertIn(429, codes)
                finally:
                    os.environ.pop("EBPF_GNN_LOGIN_RATE_LIMIT", None)
            finally:
                srv.shutdown()
                srv.server_close()

        # Restore STATE.auth back to main test DB after short_ttl cleanup
        from dashboard.server import STATE
        STATE.configure_auth(auth_db_path=self.db_path, session_ttl_seconds=3600)

    def test_07_env_var_headless_bootstrap(self):
        with tempfile.TemporaryDirectory() as tmp3:
            db3 = os.path.join(tmp3, "env_boot.db")
            pw = _gen_pw()
            os.environ["EBPF_GNN_ADMIN_USERNAME"] = "env_root"
            os.environ["EBPF_GNN_ADMIN_EMAIL"] = "env_root@soc.local"
            os.environ["EBPF_GNN_ADMIN_PASSWORD"] = pw
            try:
                am = AuthManager(db_path=db3)
                self.assertFalse(am.needs_initial_setup())
                u, _, _, _ = am.authenticate("env_root", pw, ip_address="127.0.0.1")
                self.assertEqual(u["role"], "super_admin")
            finally:
                os.environ.pop("EBPF_GNN_ADMIN_USERNAME", None)
                os.environ.pop("EBPF_GNN_ADMIN_EMAIL", None)
                os.environ.pop("EBPF_GNN_ADMIN_PASSWORD", None)


if __name__ == "__main__":
    unittest.main()
