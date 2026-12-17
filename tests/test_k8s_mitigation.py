import json
import os
import sys
import tempfile
import unittest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from daemon.k8s_mitigation import K8sMitigationController, MitigationPolicy
from daemon.provenance_dag import ProvenanceDAG
from daemon.telemetry_generator import TelemetryGenerator


class MockCoreV1Api:
    def __init__(self, mode="ok"):
        self.mode = mode
        self.calls = []

    def patch_namespaced_pod(self, name, namespace, body, **kwargs):
        self.calls.append(("patch", name, namespace, body))
        if self.mode == "timeout":
            raise TimeoutError("API server request timed out")
        if self.mode == "error":
            raise RuntimeError("403 Forbidden")

    def delete_namespaced_pod(self, name, namespace, grace_period_seconds=0, **kwargs):
        self.calls.append(("delete", name, namespace, grace_period_seconds))


class MockNetworkingV1Api:
    def __init__(self):
        self.calls = []

    def create_namespaced_network_policy(self, namespace, body, **kwargs):
        self.calls.append(("create_np", namespace, body["metadata"]["name"]))

    def delete_namespaced_network_policy(self, name, namespace, **kwargs):
        self.calls.append(("delete_np", namespace, name))


class TestK8sMitigation(unittest.TestCase):

    def test_mitre_mapping_all_four_techniques(self):
        gen = TelemetryGenerator(seed=10)
        mit = K8sMitigationController(dry_run=True, audit_log_path="", verbose=False)

        cases = [
            (gen.generate_dirty_pipe_exploit, "T1068"),
            (gen.generate_runc_breakout_exploit, "T1611"),
            (gen.generate_cap_sys_admin_release_agent_exploit, "T1068"),
            (gen.generate_docker_sock_exploit, "T1610"),
            (gen.generate_ptrace_injection_exploit, "T1055"),
        ]
        for fn, expected_id in cases:
            dag = ProvenanceDAG()
            evs = fn()
            for e in evs:
                dag.add_event(e)
            sg = dag.extract_causal_subgraph(evs[-1].pid)
            self.assertEqual(mit.classify_mitre_threat(sg).technique_id, expected_id)

    def test_mock_k8s_api_isolation_eviction_and_rollback(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            audit_path = os.path.join(tmpdir, "audit.jsonl")
            core = MockCoreV1Api(mode="ok")
            net = MockNetworkingV1Api()
            mit = K8sMitigationController(
                dry_run=False,
                audit_log_path=audit_path,
                k8s_core_api=core,
                k8s_net_api=net,
                verbose=False,
            )
            self.assertEqual(mit.execution_mode, "injected_k8s_api")

            # Quarantine isolate (score 0.80 -> QUARANTINE_ISOLATE for T1068)
            gen = TelemetryGenerator(seed=11)
            dag = ProvenanceDAG()
            evs = gen.generate_dirty_pipe_exploit()
            for e in evs:
                dag.add_event(e)
            sg = dag.extract_causal_subgraph(evs[-1].pid)

            res = mit.execute_mitigation("web-1", "prod", subgraph=sg, breakout_score=0.80)
            self.assertEqual(res["status"], "MITIGATED")
            self.assertEqual(res["policy"], MitigationPolicy.QUARANTINE_ISOLATE.value)
            self.assertTrue(res["rollback_supported"])
            self.assertEqual(len(core.calls), 1)  # patch only, not delete
            self.assertEqual(len(net.calls), 1)   # create_np

            rb = mit.rollback_mitigation("web-1", "prod")
            self.assertEqual(rb["status"], "ROLLED_BACK")
            self.assertEqual(net.calls[-1][0], "delete_np")

            with open(audit_path, "r", encoding="utf-8") as f:
                lines = [json.loads(line) for line in f]
            self.assertEqual(len(lines), 2)

    def test_timeout_and_failure_handling(self):
        core_timeout = MockCoreV1Api(mode="timeout")
        mit_t = K8sMitigationController(
            dry_run=False, audit_log_path="", k8s_core_api=core_timeout, verbose=False
        )
        res_t = mit_t.execute_mitigation("pod-t", "default", breakout_score=0.95)
        self.assertEqual(res_t["status"], "TIMEOUT")
        self.assertIn("timeout", res_t["error"].lower())

        core_err = MockCoreV1Api(mode="error")
        mit_e = K8sMitigationController(
            dry_run=False, audit_log_path="", k8s_core_api=core_err, verbose=False
        )
        res_e = mit_e.execute_mitigation("pod-e", "default", breakout_score=0.95)
        self.assertEqual(res_e["status"], "FAILED")
        self.assertIn("403", res_e["error"])

    def test_protected_namespace_guard(self):
        mit = K8sMitigationController(dry_run=True, audit_log_path="", verbose=False)
        res = mit.execute_mitigation("coredns-123", "kube-system", breakout_score=0.99)
        self.assertEqual(res["status"], "BLOCKED_PROTECTED_NAMESPACE")
        self.assertFalse(res["rollback_supported"])


if __name__ == "__main__":
    unittest.main()
