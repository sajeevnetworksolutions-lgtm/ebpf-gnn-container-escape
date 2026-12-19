import http.cookiejar
import json
import os
import secrets
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from dashboard.server import create_server


class TestDashboardAPI(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._tmp_dir = tempfile.TemporaryDirectory()
        cls.auth_db = os.path.join(cls._tmp_dir.name, "test_dash_auth.db")
        cls.server = create_server(port=0, auth_db_path=cls.auth_db)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.cj = http.cookiejar.CookieJar()
        cls.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cls.cj))
        setup_pw = f"TestAdm!_{secrets.token_urlsafe(12)}"
        setup_req = urllib.request.Request(
            f"{cls.base}/api/auth/setup",
            data=json.dumps({
                "username": "dash_admin",
                "email": "dash_admin@soc.local",
                "full_name": "Dashboard Test Admin",
                "password": setup_pw,
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with cls.opener.open(setup_req, timeout=5) as resp:
            cls.csrf_token = json.loads(resp.read().decode("utf-8")).get("csrf_token", "")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls._tmp_dir.cleanup()

    def _get(self, path):
        with self.opener.open(f"{self.base}{path}", timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")

    def _post(self, path, payload, with_auth=True):
        headers = {"Content-Type": "application/json"}
        if with_auth and self.csrf_token:
            headers["X-CSRF-Token"] = self.csrf_token
        req = urllib.request.Request(
            f"{self.base}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        opener = self.opener if with_auth else urllib.request.build_opener()
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_html_and_health_and_metrics(self):
        status, html = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("eBPF-GNN", html)
        self.assertIn("--bg-canvas: #f8fafc", html)  # Strict Light Mode verified
        self.assertNotIn("#060a13", html)  # No dark mode theme canvas
        self.assertIn('aria-label="eBPF-GNN Logo"', html)
        self.assertIn("System Provenance DAG", html)
        self.assertIn("API: UNREACHABLE", html)  # Explicit backend-offline handler present
        self.assertIn("dag-empty-state", html)
        self.assertNotIn("$G_t", html)  # No broken raw LaTeX in HTML heading

        status, h_raw = self._get("/api/health")
        self.assertEqual(status, 200)
        h = json.loads(h_raw)
        self.assertEqual(h["status"], "ok")
        self.assertTrue(h["model_loaded"])
        self.assertIn("last_updated_utc", h)
        self.assertIn("dataset_loaded", h)

        status, m_raw = self._get("/api/metrics")
        self.assertEqual(status, 200)
        m = json.loads(m_raw)
        self.assertIn("checkpoint_metrics", m)
        self.assertIn("mitigations_executed", m)
        self.assertIn("last_threat_classification", m)
        self.assertIn("recent_latencies_ms", m)

    def test_all_simulations_and_alerts_and_event_ingest(self):
        # State-changing GET /api/simulate must be rejected with 405
        with self.assertRaises(urllib.error.HTTPError) as ctx_get:
            self._get("/api/simulate?scenario=nginx")
        self.assertEqual(ctx_get.exception.code, 405)

        for sc in ["nginx", "redis", "cicd", "dirty_pipe", "runc_leak", "cgroup_esc", "docker_sock", "ptrace"]:
            status, data = self._post("/api/simulate", {"scenario": sc})
            self.assertEqual(status, 200)
            self.assertEqual(data["scenario"], sc)
            self.assertIn("graph", data)
            self.assertIn("events_summary", data)
            self.assertGreater(len(data["graph"]["nodes"]), 0)
            self.assertIn("capabilities", data["graph"]["nodes"][0])
            if data["graph"]["edges"]:
                self.assertIn("timestamp_iso", data["graph"]["edges"][0])
            if sc in {"nginx", "redis", "cicd"}:
                self.assertFalse(data["is_anomalous"])
                self.assertEqual(data["threat_classification"], "SECURE")
            else:
                self.assertTrue(data["is_anomalous"])
                self.assertIsNotNone(data["mitigation"])
                self.assertEqual(data["threat_classification"], "MITIGATED")

        status, alerts_raw = self._get("/api/alerts")
        self.assertEqual(status, 200)
        alerts = json.loads(alerts_raw)
        self.assertGreaterEqual(alerts["count"], 5)

        # POST /api/events live ingestion
        status, ev_res = self._post("/api/events", {
            "pod_name": "api-test-pod",
            "namespace": "staging",
            "events": [
                {
                    "pid": 8801,
                    "ppid": 1,
                    "uid": 0,
                    "gid": 0,
                    "cap_effective": 0xFFFFFFFFFFFFFFFF,
                    "mnt_ns_id": 4026531840,
                    "event_type": 2,  # SETNS
                    "sub_type": 4026531840,
                    "comm": "nsenter",
                    "target_path": "/proc/1/ns/mnt",
                }
            ],
        })
        self.assertEqual(status, 200)
        self.assertTrue(ev_res["is_anomalous"])
        self.assertEqual(ev_res["mitre_id"], "T1611")

        # POST /api/mitigate rollback
        status, rb_res = self._post("/api/mitigate", {
            "action": "rollback",
            "pod_name": "api-test-pod",
            "namespace": "staging",
        })
        self.assertEqual(status, 200)
        self.assertEqual(rb_res["status"], "ROLLED_BACK")

    def test_dataset_endpoint_error_handling_and_security_controls(self):
        status, ds_raw = self._get("/api/dataset")
        self.assertEqual(status, 200)
        ds = json.loads(ds_raw)
        self.assertEqual(ds["total_samples"], 400)

        # Invalid scenario -> 400
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post("/api/simulate", {"scenario": "nonexistent"})
        self.assertEqual(ctx.exception.code, 400)

        # Unknown endpoint -> 404
        with self.assertRaises(urllib.error.HTTPError) as ctx404:
            self._get("/api/unknown")
        self.assertEqual(ctx404.exception.code, 404)

        # Invalid pod name -> 400
        with self.assertRaises(urllib.error.HTTPError) as ctx_bad_pod:
            self._post("/api/mitigate", {"pod_name": "../bad_POD!", "namespace": "default"})
        self.assertEqual(ctx_bad_pod.exception.code, 400)

        # Bearer token enforcement when EBPF_GNN_API_TOKEN is configured
        os.environ["EBPF_GNN_API_TOKEN"] = "audit-secret-token"
        try:
            with self.assertRaises(urllib.error.HTTPError) as ctx_unauth:
                self._post("/api/mitigate", {"pod_name": "web-1", "namespace": "default"}, with_auth=False)
            self.assertEqual(ctx_unauth.exception.code, 401)

            req = urllib.request.Request(
                f"{self.base}/api/mitigate",
                data=json.dumps({"pod_name": "web-1", "namespace": "default"}).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer audit-secret-token",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        finally:
            os.environ.pop("EBPF_GNN_API_TOKEN", None)


if __name__ == "__main__":
    unittest.main()
