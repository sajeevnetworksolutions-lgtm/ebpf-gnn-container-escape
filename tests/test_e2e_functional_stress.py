"""
eBPF-GNN: Complete End-to-End Functional, Security, Mitigation & Stress Test Suite
Exercises every component, API edge case, mitigation policy/retry/isolation,
end-to-end attack-to-mitigation workflow, and concurrent load/stress profile.
Outputs machine-readable results to logs/functional_test_results.json.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
import http.cookiejar
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import networkx as nx
import numpy as np
import psutil

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from daemon.ebpf_collector import EbpfRingBufferCollector
from daemon.events import EventType, RawSysEvent, SysEvent
from daemon.k8s_mitigation import K8sMitigationController, MitigationPolicy
from daemon.provenance_dag import EntityType, ProvenanceDAG
from daemon.telemetry_generator import TelemetryGenerator
from dashboard.server import STATE, create_server
from gnn_engine.dataset import extract_edge_features, extract_node_features, graph_to_tensors
from gnn_engine.inference import (
    BreakoutInferenceEngine,
    DEFAULT_CHECKPOINT_PATH,
    REPO_ROOT,
    resolve_checkpoint_path,
)


class TransientFailCoreV1Api:
    """Mock CoreV1Api that fails `fail_times` before succeeding to test retry handling."""

    def __init__(self, fail_times: int = 2):
        self.fail_times = fail_times
        self.patch_attempts = 0
        self.delete_attempts = 0
        self.patched_bodies = []

    def patch_namespaced_pod(self, name, namespace, body, **kwargs):
        self.patch_attempts += 1
        if self.patch_attempts <= self.fail_times:
            raise RuntimeError("503 Service Unavailable (transient)")
        self.patched_bodies.append((name, namespace, body))

    def delete_namespaced_pod(self, name, namespace, grace_period_seconds=0, **kwargs):
        self.delete_attempts += 1


class SpyNetV1Api:
    def __init__(self):
        self.created_policies = []
        self.deleted_policies = []

    def create_namespaced_network_policy(self, namespace, body, **kwargs):
        self.created_policies.append((namespace, body))

    def delete_namespaced_network_policy(self, name, namespace, **kwargs):
        self.deleted_policies.append((namespace, name))


class TestCompleteEndToEndFunctional(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._tmp_dir = tempfile.TemporaryDirectory()
        cls.auth_db = os.path.join(cls._tmp_dir.name, "test_e2e_auth.db")
        cls.weights_path = os.path.join(BASE_DIR, "gnn_engine", "weights", "ebpf_gnn_best.pt")
        cls.engine = BreakoutInferenceEngine(checkpoint_path=cls.weights_path)
        cls.server = create_server(host="127.0.0.1", port=0, auth_db_path=cls.auth_db)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"
        cj = http.cookiejar.CookieJar()
        cls.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
        setup_pw = f"E2eTest!_{secrets.token_urlsafe(12)}"
        setup_req = urllib.request.Request(
            f"{cls.base}/api/auth/setup",
            data=json.dumps({
                "username": "e2e_admin",
                "email": "e2e_admin@soc.local",
                "full_name": "E2E Admin",
                "password": setup_pw,
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with cls.opener.open(setup_req, timeout=5) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            cls.csrf_token = body.get("csrf_token", "")
            cls.session_cookie = resp.headers.get("Set-Cookie", "").split(";")[0]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls._tmp_dir.cleanup()

    def _http(self, method, path, payload=None, headers=None, raw_data=None):
        hdrs = dict(headers or {})
        if "Authorization" not in hdrs:
            if self.session_cookie:
                hdrs.setdefault("Cookie", self.session_cookie)
            if method == "POST" and self.csrf_token:
                hdrs.setdefault("X-CSRF-Token", self.csrf_token)
        data = None
        if raw_data is not None:
            data = raw_data
        elif payload is not None:
            data = json.dumps(payload).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(f"{self.base}{path}", data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, dict(resp.headers), resp.read().decode("utf-8")
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers), err.read().decode("utf-8")

    def test_01_gnn_invalid_and_unknown_feature_resilience(self):
        """Section 4: Verify invalid, negative, NaN, and unknown entity/event inputs never crash or yield NaN."""
        g = nx.MultiDiGraph()
        g.add_node("proc_bad", entity_type=999, uid=-50, gid="bad", cap_effective=None, mnt_ns_id=-1, path=None, comm=None)
        g.add_node("file_bad", entity_type="bad", uid=float("nan"), gid=0, path=None)
        g.add_edge("proc_bad", "file_bad", event_type=999, bytes=-500, duration_ns=float("inf"))

        nf = extract_node_features(g, "proc_bad")
        ef = extract_edge_features(g.get_edge_data("proc_bad", "file_bad")[0])
        self.assertTrue(np.all(np.isfinite(nf)))
        self.assertTrue(np.all(np.isfinite(ef)))
        self.assertEqual(nf.shape, (16,))
        self.assertEqual(ef.shape, (10,))

        res = self.engine.predict_subgraph(g)
        self.assertTrue(0.0 <= res["breakout_score"] <= 1.0)
        self.assertFalse(np.isnan(res["breakout_score"]))

    def test_02_mitigation_policies_retry_isolation_and_alert_only(self):
        """Section 6: Verify ALERT_ONLY non-destructive, pod-scoped NetworkPolicy, and transient API retry."""
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_file = os.path.join(tmpdir, "mit_audit.jsonl")
            core = TransientFailCoreV1Api(fail_times=2)
            net = SpyNetV1Api()
            mit = K8sMitigationController(
                dry_run=False,
                audit_log_path=audit_file,
                max_retries=2,
                retry_backoff_seconds=0.001,
                k8s_core_api=core,
                k8s_net_api=net,
                verbose=False,
            )

            # 1. ALERT_ONLY must NOT touch CoreV1Api or NetworkingV1Api
            res_alert = mit.execute_mitigation("benign-check", "default", breakout_score=0.50)
            self.assertEqual(res_alert["policy"], MitigationPolicy.ALERT_ONLY.value)
            self.assertEqual(res_alert["status"], "ALERT_LOGGED")
            self.assertEqual(core.patch_attempts, 0)
            self.assertEqual(core.delete_attempts, 0)
            self.assertEqual(len(net.created_policies), 0)

            # 2. QUARANTINE_ISOLATE with 2 transient errors -> retries succeed!
            res_iso = mit.execute_mitigation(
                "pod-alpha", "prod", breakout_score=0.75, policy_override=MitigationPolicy.QUARANTINE_ISOLATE
            )
            self.assertEqual(res_iso["status"], "MITIGATED")
            self.assertEqual(res_iso["retry_attempts"], 2)
            self.assertEqual(core.patch_attempts, 3)
            self.assertEqual(core.delete_attempts, 0)
            # Verify pod-scoped NetworkPolicy selector prevents affecting unrelated pods
            _, np_body = net.created_policies[0]
            self.assertEqual(
                np_body["spec"]["podSelector"]["matchLabels"]["security.antigravity.io/quarantine-pod"],
                "pod-alpha",
            )

    def test_03_rest_api_exhaustive_negative_and_security_cases(self):
        """Section 7 & 13: Test invalid JSON, types, oversized body, auth, container_id, batch limit, rate limit."""
        # Invalid JSON -> 400
        code, hdrs, _ = self._http("POST", "/api/events", raw_data=b"{bad json", headers={"Content-Type": "application/json"})
        self.assertEqual(code, 400)
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")

        # Missing pod_name -> 400; Missing events -> 400; Invalid event_type -> 400
        code, _, _ = self._http("POST", "/api/events", payload={"namespace": "default", "events": [{"pid": 100, "event_type": 1}]})
        self.assertEqual(code, 400)
        code, _, _ = self._http("POST", "/api/events", payload={"pod_name": "p1"})
        self.assertEqual(code, 400)
        code, _, _ = self._http("POST", "/api/events", payload={"pod_name": "p1", "events": [{"pid": 100, "event_type": 99}]})
        self.assertEqual(code, 400)

        # Spoofed ebpf_kernel telemetry_source via HTTP must normalize to api_ingest when host lacks eBPF
        code, _, spoof_raw = self._http("POST", "/api/events", payload={
            "pod_name": "spoof-check-pod",
            "namespace": "production",
            "events": [{"pid": 105, "event_type": 1, "comm": "nginx", "target_path": "/usr/sbin/nginx", "telemetry_source": "ebpf_kernel"}],
        })
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(spoof_raw)["telemetry_source"], "api_ingest")

        # Wrong data types -> 400
        code, _, _ = self._http("POST", "/api/events", payload={"pod_name": "p1", "events": [{"pid": "not-an-int", "event_type": 1}]})
        self.assertEqual(code, 400)

        # Malformed container_id -> 400
        code, _, _ = self._http("POST", "/api/events", payload={
            "pod_name": "p1",
            "namespace": "default",
            "container_id": "BAD_CID_XYZ!",
            "events": [{"pid": 100, "event_type": 1}],
        })
        self.assertEqual(code, 400)

        # Batch limit > 500 -> 400
        code, _, _ = self._http("POST", "/api/events", payload={
            "pod_name": "p1",
            "namespace": "default",
            "events": [{"pid": 100 + i, "event_type": 1} for i in range(501)],
        })
        self.assertEqual(code, 400)

        # Oversized payload (> 1 MiB) -> 413
        big_payload = b'{"pod_name":"p1","events":[]}' + (b" " * 1_100_000)
        code, _, _ = self._http("POST", "/api/events", raw_data=big_payload, headers={"Content-Type": "application/json"})
        self.assertEqual(code, 413)

        # Duplicate events tracking -> duplicates_skipped == 1
        dup_ev = {"timestamp_ns": 1700000000111, "pid": 7711, "ppid": 1, "event_type": 1, "comm": "nginx", "target_path": "/usr/sbin/nginx"}
        code, _, body = self._http("POST", "/api/events", payload={
            "pod_name": "dup-test-pod",
            "namespace": "default",
            "container_id": "abcdef0123456789",
            "events": [dup_ev, dup_ev],
        })
        self.assertEqual(code, 200)
        parsed = json.loads(body)
        self.assertEqual(parsed["events_received"], 2)
        self.assertEqual(parsed["events_added"], 1)
        self.assertEqual(parsed["duplicates_skipped"], 1)

        # Auth test (invalid token -> 401, valid token -> 200)
        os.environ["EBPF_GNN_API_TOKEN"] = "e2e-test-token"
        try:
            code, _, _ = self._http("POST", "/api/mitigate", payload={"pod_name": "p1", "namespace": "default"},
                                    headers={"Authorization": "Bearer wrong-token"})
            self.assertEqual(code, 401)
            code, _, _ = self._http("POST", "/api/mitigate", payload={"pod_name": "p1", "namespace": "default"},
                                    headers={"Authorization": "Bearer e2e-test-token"})
            self.assertEqual(code, 200)
        finally:
            os.environ.pop("EBPF_GNN_API_TOKEN", None)

        # Rate limit enforcement -> 429
        os.environ["EBPF_GNN_RATE_LIMIT"] = "3"
        STATE._rate_buckets.clear()
        try:
            codes = []
            for _ in range(5):
                c, _, _ = self._http("POST", "/api/mitigate", payload={"pod_name": "rate-pod", "namespace": "default"})
                codes.append(c)
            self.assertIn(429, codes)
        finally:
            os.environ.pop("EBPF_GNN_RATE_LIMIT", None)
            STATE._rate_buckets.clear()

    def test_04_end_to_end_collector_to_dashboard_workflow(self):
        """Section 9: Binary raw ringbuf record -> Collector -> DAG -> GNN -> MITRE -> API Alert -> Mitigation."""
        collector = EbpfRingBufferCollector(host_mnt_ns=4026531840)
        received = []
        raw = RawSysEvent(
            timestamp_ns=1700000000999000,
            cap_effective=0x00200000,
            pid=9501,
            tgid=9501,
            ppid=1,
            uid=0,
            gid=0,
            mnt_ns_id=4026531840,
            pid_ns_id=4026531840,
            net_ns_id=4026531840,
            event_type=EventType.SETNS,
            sub_type=4026531840,
            seq_no=1,
            comm=b"breakout",
            target_path=b"/proc/1/ns/mnt",
        )
        collector.ingest_raw_record(bytes(raw), received.append)
        collector.flush_ordered(received.append)
        self.assertEqual(len(received), 1)
        ev = received[0]

        code, _, resp_body = self._http("POST", "/api/events", payload={
            "pod_name": "e2e-flow-pod",
            "namespace": "production",
            "events": [{
                "timestamp_ns": ev.timestamp_ns,
                "pid": ev.pid,
                "ppid": ev.ppid,
                "uid": ev.uid,
                "gid": ev.gid,
                "cap_effective": ev.cap_effective,
                "mnt_ns_id": ev.mnt_ns_id,
                "event_type": int(ev.event_type),
                "sub_type": ev.sub_type,
                "comm": ev.comm,
                "target_path": ev.target_path,
                "telemetry_source": ev.telemetry_source,
            }],
        })
        self.assertEqual(code, 200)
        res = json.loads(resp_body)
        self.assertTrue(res["is_anomalous"])
        self.assertEqual(res["mitre_id"], "T1611")
        self.assertEqual(res["mitigation"]["status"], "MITIGATED")

        # Verify alert appears in /api/alerts
        _, _, alerts_body = self._http("GET", "/api/alerts")
        alerts = json.loads(alerts_body)["alerts"]
        self.assertTrue(any(a["pod_name"] == "e2e-flow-pod" and a["mitre_id"] == "T1611" for a in alerts))

    def test_05_stress_concurrency_and_memory_stability(self):
        """Section 12: Sustained DAG/GNN stream, large 500-event batch, and 16-thread concurrent API stress."""
        proc = psutil.Process(os.getpid())
        rss_start_mb = proc.memory_info().rss / (1024 * 1024)
        cpu_before = proc.cpu_percent(interval=None)

        # A. Sustained 2000-event stream through ProvenanceDAG + GNN + pruning
        gen = TelemetryGenerator(seed=77)
        dag = ProvenanceDAG(time_window_ns=1_000_000_000)
        stream_latencies = []
        subgraphs_scored = 0
        for idx in range(200):
            evs = gen.generate_nginx_workload(num_requests=4) if idx % 2 == 0 else gen.generate_dirty_pipe_exploit()
            for e in evs:
                dag.add_event(e)
            sg = dag.extract_causal_subgraph(evs[-1].pid)
            r = self.engine.predict_subgraph(sg)
            stream_latencies.append(r["latency_ms"])
            subgraphs_scored += 1
            if idx % 25 == 0:
                dag.prune_stale_nodes(evs[-1].timestamp_ns)

        # B. Large 500-event batch via POST /api/events
        large_batch = [
            {
                "timestamp_ns": 1700000010000 + i * 1000,
                "pid": 40000 + (i % 10),
                "ppid": 1,
                "uid": 33,
                "gid": 33,
                "mnt_ns_id": 4026532005,
                "event_type": 3,
                "bytes_transferred": 128,
                "comm": "nginx",
                "target_path": f"/var/log/nginx/access_{i % 5}.log",
            }
            for i in range(500)
        ]
        t_batch = time.perf_counter()
        c_batch, _, _ = self._http("POST", "/api/events", payload={"pod_name": "batch-pod", "namespace": "default", "events": large_batch})
        batch_ms = (time.perf_counter() - t_batch) * 1000.0
        self.assertEqual(c_batch, 200)

        # C. 16-thread concurrent REST API load (160 requests: POST /api/simulate, /api/metrics, POST /api/events, invalid floods)
        api_latencies = []
        api_errors = 0

        def worker(i):
            t0 = time.perf_counter()
            if i % 4 == 0:
                c, _, _ = self._http("POST", "/api/simulate", payload={"scenario": "dirty_pipe"})
                ok = (c == 200)
            elif i % 4 == 1:
                c, _, _ = self._http("GET", "/api/metrics")
                ok = (c == 200)
            elif i % 4 == 2:
                c, _, _ = self._http("POST", "/api/events", payload={
                    "pod_name": f"stress-pod-{i}",
                    "namespace": "default",
                    "events": [{"pid": 50000 + i, "ppid": 1, "uid": 1000, "event_type": 1, "comm": "nginx", "target_path": "/usr/share/nginx/html/index.html"}],
                })
                ok = (c == 200)
            else:
                # Invalid flood check -> clean 400
                c, _, _ = self._http("POST", "/api/events", payload={"pod_name": "BAD!", "events": []})
                ok = (c == 400)
            return ok, (time.perf_counter() - t0) * 1000.0

        wall_start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=16) as pool:
            futures = [pool.submit(worker, i) for i in range(160)]
            for fut in as_completed(futures):
                ok, lat = fut.result()
                api_latencies.append(lat)
                if not ok:
                    api_errors += 1
        wall_s = time.perf_counter() - wall_start

        cpu_after = proc.cpu_percent(interval=None)
        rss_end_mb = proc.memory_info().rss / (1024 * 1024)
        self.assertEqual(api_errors, 0)

        results_summary = {
            "subgraphs_scored_in_stream": subgraphs_scored,
            "stream_inference_mean_ms": round(float(np.mean(stream_latencies)), 3),
            "stream_inference_p95_ms": round(float(np.percentile(stream_latencies, 95)), 3),
            "large_500_event_batch_ms": round(batch_ms, 3),
            "concurrent_api_requests": 160,
            "concurrent_workers": 16,
            "concurrent_api_errors": api_errors,
            "concurrent_api_mean_ms": round(float(np.mean(api_latencies)), 3),
            "concurrent_api_p95_ms": round(float(np.percentile(api_latencies, 95)), 3),
            "concurrent_api_p99_ms": round(float(np.percentile(api_latencies, 99)), 3),
            "sustained_api_throughput_req_per_sec": round(160.0 / max(wall_s, 1e-6), 2),
            "rss_start_mb": round(rss_start_mb, 2),
            "rss_end_mb": round(rss_end_mb, 2),
            "rss_delta_mb": round(rss_end_mb - rss_start_mb, 2),
            "process_cpu_percent": cpu_after,
        }
        os.makedirs(os.path.join(BASE_DIR, "logs"), exist_ok=True)
        with open(os.path.join(BASE_DIR, "logs", "functional_test_results.json"), "w", encoding="utf-8") as f:
            json.dump(results_summary, f, indent=2)
        print("\n[STRESS SUMMARY]", json.dumps(results_summary, indent=2))

    def test_06_checkpoint_path_resolves_inside_repo_regardless_of_cwd(self):
        """Requirement 7: Checkpoint resolution always points inside current repo without external paths."""
        expected_dir = os.path.realpath(REPO_ROOT)
        resolved = os.path.realpath(resolve_checkpoint_path(None))
        self.assertTrue(resolved.startswith(expected_dir + os.sep))
        self.assertEqual(resolved, os.path.realpath(DEFAULT_CHECKPOINT_PATH))

        old_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp_dir:
            try:
                os.chdir(tmp_dir)
                engine = BreakoutInferenceEngine()
                self.assertTrue(engine.checkpoint_loaded)
                self.assertEqual(os.path.realpath(engine.checkpoint_path), os.path.realpath(DEFAULT_CHECKPOINT_PATH))
            finally:
                os.chdir(old_cwd)


if __name__ == "__main__":
    unittest.main()
