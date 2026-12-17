import json
import os
import sys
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
        cls.server = create_server(port=0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _get(self, path):
        with urllib.request.urlopen(f"{self.base}{path}", timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")

    def _post(self, path, payload):
        req = urllib.request.Request(
            f"{self.base}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_html_and_health_and_metrics(self):
        status, html = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("eBPF-GNN", html)
        self.assertNotIn("bg-slate-950", html)  # Light mode verified

        status, h_raw = self._get("/api/health")
        self.assertEqual(status, 200)
        h = json.loads(h_raw)
        self.assertEqual(h["status"], "ok")
        self.assertTrue(h["model_loaded"])

        status, m_raw = self._get("/api/metrics")
        self.assertEqual(status, 200)
        m = json.loads(m_raw)
        self.assertIn("checkpoint_metrics", m)

    def test_all_simulations_and_alerts_and_event_ingest(self):
        for sc in ["nginx", "redis", "cicd", "dirty_pipe", "runc_leak", "cgroup_esc", "docker_sock", "ptrace"]:
            status, body = self._get(f"/api/simulate?scenario={sc}")
            self.assertEqual(status, 200)
            data = json.loads(body)
            self.assertEqual(data["scenario"], sc)
            self.assertIn("graph", data)
            if sc in {"nginx", "redis", "cicd"}:
                self.assertFalse(data["is_anomalous"])
            else:
                self.assertTrue(data["is_anomalous"])
                self.assertIsNotNone(data["mitigation"])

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


if __name__ == "__main__":
    unittest.main()
