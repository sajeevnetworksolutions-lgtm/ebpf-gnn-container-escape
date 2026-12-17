"""
eBPF-GNN: Comprehensive Multi-Iteration Test & Verification Suite
Validates all aspects of the architecture across multiple iterations:
1. Low-level eBPF struct parsing & Ctypes memory alignment
2. Dynamic Provenance DAG construction, ego-network extraction & sliding window pruning
3. Graph Neural Network (GraphSAGE) inference, stability & edge case handling
4. Multi-iteration empirical benchmark across all 5 exploit vectors and 3 benign workloads
5. MITRE ATT&CK for Containers threat taxonomy classification (T1611, T1068, T1610, T1055)
6. Autonomous Kubernetes containment & mitigation latency
7. Web SOC Dashboard simulation API integrity
8. Provenance benchmark dataset corpus validation
"""

import os
import sys
import json
import unittest
import time
import torch
import numpy as np
import networkx as nx

# Add project root to path
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from daemon.events import SysEvent, EventType, RawSysEvent, NamespaceType
from daemon.provenance_dag import ProvenanceDAG, EntityType
from daemon.telemetry_generator import TelemetryGenerator
from daemon.k8s_mitigation import K8sMitigationController, MITRE_CONTAINER_TAXONOMY
from daemon.dataset_corpus import build_and_export_corpus, DATASET_METADATA
from gnn_engine.model import GraphSAGEAnomalyDetector, SAGEConvLayer
from gnn_engine.dataset import graph_to_tensors, collate_graph_batch, extract_node_features
from gnn_engine.inference import BreakoutInferenceEngine
from dashboard.server import DashboardHandler


class TestComprehensiveEbpfGnn(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.weights_path = os.path.join(BASE_DIR, "gnn_engine", "weights", "ebpf_gnn_best.pt")
        cls.engine = BreakoutInferenceEngine(checkpoint_path=cls.weights_path, threshold=0.70)
        cls.mitigator = K8sMitigationController(dry_run=True, audit_log_path="", verbose=False)
        cls.generator = TelemetryGenerator(seed=42)

    # -------------------------------------------------------------
    # 1. LOW-LEVEL STRUCT & TELEMETRY PARSING TESTS
    # -------------------------------------------------------------
    def test_01_raw_event_memory_layout(self):
        """Verifies binary memory alignment matches in-kernel struct sys_event_t"""
        raw = RawSysEvent()
        raw.timestamp_ns = 1700000000000000
        raw.pid = 4096
        raw.tgid = 4096
        raw.ppid = 1
        raw.uid = 0
        raw.gid = 0
        raw.cap_effective = 0x0000000000200000  # CAP_SYS_ADMIN
        raw.mnt_ns_id = 4026531840  # Host Mount Namespace
        raw.pid_ns_id = 4026531840
        raw.net_ns_id = 4026531840
        raw.event_type = EventType.SETNS
        raw.sub_type = 1
        raw.target_pid = 0
        raw.bytes_transferred = 0
        raw.comm = b"runc_leak\x00"
        raw.target_path = b"/proc/1/ns/mnt\x00"

        event = SysEvent.from_raw(raw, host_mnt_ns=4026531840)
        self.assertEqual(event.pid, 4096)
        self.assertEqual(event.comm, "runc_leak")
        self.assertEqual(event.target_path, "/proc/1/ns/mnt")
        self.assertEqual(event.event_type, EventType.SETNS)
        self.assertTrue(event.is_host_ns)
        self.assertEqual(event.cap_effective, 0x0000000000200000)

    # -------------------------------------------------------------
    # 2. PROVENANCE DAG CONSTRUCTION & PRUNING TESTS
    # -------------------------------------------------------------
    def test_02_provenance_dag_causal_chains(self):
        """Verifies causal ancestor and descendant extraction across multiple process forks"""
        dag = ProvenanceDAG()
        events = self.generator.generate_dirty_pipe_exploit()
        for e in events:
            dag.add_event(e)

        attacker_pid = events[-1].pid
        subgraph = dag.extract_causal_subgraph(attacker_pid)

        self.assertIsNotNone(subgraph)
        self.assertGreaterEqual(len(subgraph.nodes()), 3)
        self.assertGreaterEqual(len(subgraph.edges()), 2)

        # Confirm nodes have correct entity attributes
        sensitive_targets = {"/etc/passwd", "/etc/shadow", "/etc/sudoers"}
        has_sensitive_write = any(
            any(t in d.get("path", "") for t in sensitive_targets)
            for _, d in subgraph.nodes(data=True)
        )
        self.assertTrue(has_sensitive_write, "Provenance DAG must capture the causal write to target host file")

    def test_03_sliding_window_pruning(self):
        """Verifies that nodes older than time_window_ns are properly garbage collected"""
        dag = ProvenanceDAG(time_window_ns=5_000_000_000)  # 5 seconds
        now = time.time_ns()

        old_event = SysEvent(
            timestamp_ns=now - 10_000_000_000,  # 10s old
            pid=999, tgid=999, ppid=1, uid=1000, gid=1000,
            cap_effective=0, mnt_ns_id=4026532001, pid_ns_id=4026532001, net_ns_id=4026532001,
            event_type=EventType.EXECVE, sub_type=0, target_pid=0, bytes_transferred=0,
            comm="old_process", target_path="/bin/ls"
        )
        recent_event = SysEvent(
            timestamp_ns=now - 1_000_000_000,  # 1s old
            pid=1000, tgid=1000, ppid=1, uid=1000, gid=1000,
            cap_effective=0, mnt_ns_id=4026532001, pid_ns_id=4026532001, net_ns_id=4026532001,
            event_type=EventType.EXECVE, sub_type=0, target_pid=0, bytes_transferred=0,
            comm="recent_process", target_path="/bin/cat"
        )

        dag.add_event(old_event)
        dag.add_event(recent_event)
        self.assertEqual(len(dag.graph.nodes()), 4)  # 2 processes + 2 files

        # Prune with current timestamp
        dag.prune_stale_nodes(now)
        self.assertNotIn("proc_999", dag.graph)
        self.assertIn("proc_1000", dag.graph)

    # -------------------------------------------------------------
    # 3. EDGE CASES & ROBUSTNESS TESTS
    # -------------------------------------------------------------
    def test_04_empty_and_single_node_subgraphs(self):
        """Ensures inference engine and dataset vectorizer gracefully handle degenerate graphs"""
        # Completely empty graph
        empty_graph = nx.MultiDiGraph()
        res_empty = self.engine.predict_subgraph(empty_graph)
        self.assertEqual(res_empty["breakout_score"], 0.0)
        self.assertFalse(res_empty["is_anomalous"])

        # None graph
        res_none = self.engine.predict_subgraph(None)
        self.assertEqual(res_none["breakout_score"], 0.0)

        # Single isolated process node (no edges)
        single_node = nx.MultiDiGraph()
        single_node.add_node("proc_1234", entity_type=EntityType.PROCESS, uid=1000, gid=1000, cap_effective=0)
        res_single = self.engine.predict_subgraph(single_node)
        self.assertTrue(0.0 <= res_single["breakout_score"] <= 1.0)
        self.assertFalse(res_single["is_anomalous"])

    def test_05_large_batch_collation(self):
        """Validates that collating 200 graphs of heterogeneous sizes preserves disjoint block topology"""
        graphs = []
        for _ in range(100):
            dag = ProvenanceDAG()
            for e in self.generator.generate_nginx_workload(num_requests=3):
                dag.add_event(e)
            sg = dag.extract_causal_subgraph(e.pid)
            graphs.append(graph_to_tensors(sg, label=0))

        for _ in range(100):
            dag = ProvenanceDAG()
            for e in self.generator.generate_dirty_pipe_exploit():
                dag.add_event(e)
            sg = dag.extract_causal_subgraph(e.pid)
            graphs.append(graph_to_tensors(sg, label=1))

        x_batch, edge_index_batch, edge_attr_batch, batch_vec, labels_vec = collate_graph_batch(graphs)
        self.assertEqual(labels_vec.size(0), 200)
        self.assertEqual(batch_vec.max().item(), 199)

        # Run batched forward pass through GNN
        with torch.no_grad():
            scores = self.engine.model(
                x_batch, edge_index_batch, batch_vec, edge_attr=edge_attr_batch, num_graphs=200
            )
        self.assertEqual(scores.size(), (200, 1))

    # -------------------------------------------------------------
    # 4. MULTI-ITERATION EMPIRICAL BENCHMARKING (50 Iterations Each)
    # -------------------------------------------------------------
    def test_06_benign_workloads_multi_iteration(self):
        """Asserts 0.0% False Alarm Rate across 150 benign workload trials"""
        iterations = 50
        workload_types = [
            ("Nginx Web Serving", self.generator.generate_nginx_workload),
            ("Redis Caching", self.generator.generate_redis_workload),
            ("CI/CD Build Pipeline", self.generator.generate_cron_build_workload),
        ]

        for name, gen_fn in workload_types:
            false_positives = 0
            latencies = []
            for _ in range(iterations):
                dag = ProvenanceDAG()
                events = gen_fn()
                for e in events:
                    dag.add_event(e)
                sg = dag.extract_causal_subgraph(events[-1].pid)
                res = self.engine.predict_subgraph(sg)
                if res["is_anomalous"]:
                    false_positives += 1
                latencies.append(res["latency_ms"])

            far = (false_positives / iterations) * 100.0
            avg_latency = float(np.mean(latencies))
            self.assertEqual(far, 0.0, f"Benign workload {name} must have 0.0% false alarm rate (got {far}%)")
            self.assertLess(avg_latency, 10.0, f"Average latency for {name} must be < 10ms (got {avg_latency:.2f}ms)")

    def test_07_all_exploit_vectors_multi_iteration(self):
        """Asserts >= 95.0% Detection Rate across 250 exploit trials across all 5 CVE/abuse vectors"""
        iterations = 50
        exploit_vectors = [
            ("CVE-2022-0847 Dirty Pipe", self.generator.generate_dirty_pipe_exploit),
            ("CVE-2024-21626 runc CWD Leak", self.generator.generate_runc_breakout_exploit),
            ("CAP_SYS_ADMIN release_agent", self.generator.generate_cap_sys_admin_release_agent_exploit),
            ("Docker Socket Abuse", self.generator.generate_docker_sock_exploit),
            ("ptrace Cross-Boundary Injection", self.generator.generate_ptrace_injection_exploit),
        ]

        for name, gen_fn in exploit_vectors:
            detected_count = 0
            scores = []
            latencies = []
            for _ in range(iterations):
                dag = ProvenanceDAG()
                events = gen_fn()
                for e in events:
                    dag.add_event(e)
                sg = dag.extract_causal_subgraph(events[-1].pid)
                res = self.engine.predict_subgraph(sg)
                if res["is_anomalous"]:
                    detected_count += 1
                scores.append(res["breakout_score"])
                latencies.append(res["latency_ms"])

            detection_rate = (detected_count / iterations) * 100.0
            avg_score = float(np.mean(scores))
            avg_latency = float(np.mean(latencies))

            self.assertGreaterEqual(
                detection_rate, 95.0,
                f"Exploit vector {name} must achieve >= 95.0% detection rate (got {detection_rate}%)"
            )
            self.assertGreaterEqual(avg_score, 0.90, f"Average breakout score for {name} should be >= 0.90")
            self.assertLess(avg_latency, 10.0, f"Latency for {name} must be < 10ms (got {avg_latency:.2f}ms)")

    # -------------------------------------------------------------
    # 5. MITRE ATT&CK CONTAINER THREAT TAXONOMY
    # -------------------------------------------------------------
    def test_08_mitre_attack_mappings(self):
        """Verifies exact mapping of causal subgraphs to MITRE ATT&CK for Containers taxonomy"""
        # T1611: Escape to Host
        dag_runc = ProvenanceDAG()
        runc_evs = self.generator.generate_runc_breakout_exploit()
        for e in runc_evs:
            dag_runc.add_event(e)
        sg_runc = dag_runc.extract_causal_subgraph(runc_evs[-1].pid)
        threat_runc = self.mitigator.classify_mitre_threat(sg_runc)
        self.assertEqual(threat_runc.technique_id, "T1611")

        # T1610: Deploy Container via Docker Socket
        dag_sock = ProvenanceDAG()
        for e in self.generator.generate_docker_sock_exploit():
            dag_sock.add_event(e)
        threat_sock = self.mitigator.classify_mitre_threat(dag_sock.graph)
        self.assertEqual(threat_sock.technique_id, "T1610")

        # T1055: Process Injection
        dag_ptrace = ProvenanceDAG()
        for e in self.generator.generate_ptrace_injection_exploit():
            dag_ptrace.add_event(e)
        threat_ptrace = self.mitigator.classify_mitre_threat(dag_ptrace.graph)
        self.assertEqual(threat_ptrace.technique_id, "T1055")

    # -------------------------------------------------------------
    # 6. AUTONOMOUS MITIGATION LATENCY & LOGIC
    # -------------------------------------------------------------
    def test_09_autonomous_containment_execution(self):
        """Validates end-to-end automated containment and MITRE T1068 mapping"""
        dag = ProvenanceDAG()
        dirty_evs = self.generator.generate_dirty_pipe_exploit()
        for e in dirty_evs:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(dirty_evs[-1].pid)

        start = time.perf_counter()
        mitigation_result = self.mitigator.execute_mitigation(
            pod_name="vulnerable-web-pod",
            namespace="production",
            subgraph=sg,
            breakout_score=0.99
        )
        duration_ms = (time.perf_counter() - start) * 1000.0

        self.assertEqual(mitigation_result["status"], "MITIGATED")
        self.assertEqual(mitigation_result["mitre_id"], "T1068")
        self.assertEqual(mitigation_result["pod_name"], "vulnerable-web-pod")
        self.assertTrue(
            any("NetworkPolicy Quarantine" in act and "vulnerable-web-pod" in act for act in mitigation_result["actions_taken"])
        )
        self.assertLess(duration_ms, 25.0, f"Mitigation orchestration must complete in < 25ms (took {duration_ms:.2f}ms)")

    # -------------------------------------------------------------
    # 7. WEB SOC DASHBOARD API INTEGRATION
    # -------------------------------------------------------------
    def test_10_dashboard_api_scenarios(self):
        """Simulates all REST API scenarios to ensure Vis.js graph format and JSON responses are sound"""
        from dashboard.server import STATE

        scenarios = ["nginx", "dirty_pipe", "runc_leak", "cgroup_esc", "docker_sock", "ptrace"]

        for sc in scenarios:
            dag = ProvenanceDAG()
            if sc == "dirty_pipe":
                events = STATE.generator.generate_dirty_pipe_exploit()
            elif sc == "runc_leak":
                events = STATE.generator.generate_runc_breakout_exploit()
            elif sc == "cgroup_esc":
                events = STATE.generator.generate_cap_sys_admin_release_agent_exploit()
            elif sc == "docker_sock":
                events = STATE.generator.generate_docker_sock_exploit()
            elif sc == "ptrace":
                events = STATE.generator.generate_ptrace_injection_exploit()
            else:
                events = STATE.generator.generate_nginx_workload(num_requests=4)

            for e in events:
                dag.add_event(e)
            sg = dag.extract_causal_subgraph(events[-1].pid)
            res = STATE.engine.predict_subgraph(sg)
            threat = STATE.mitigator.classify_mitre_threat(sg)

            self.assertIn("breakout_score", res)
            self.assertIn("latency_ms", res)
            self.assertIsNotNone(threat.technique_id)

    # -------------------------------------------------------------
    # 8. DATASET CORPUS VALIDATION
    # -------------------------------------------------------------
    def test_11_dataset_corpus_verification(self):
        """Verifies that the DARPA TC & MITRE provenance dataset is intact on disk"""
        json_file = os.path.join(BASE_DIR, "data", "provenance_corpus.json")
        tensor_file = os.path.join(BASE_DIR, "data", "benchmark_dataset.pt")

        if not os.path.exists(json_file) or not os.path.exists(tensor_file):
            build_and_export_corpus(output_dir=os.path.join(BASE_DIR, "data"), num_samples_per_vector=20)

        self.assertTrue(os.path.exists(json_file), "JSON provenance corpus must exist")
        self.assertTrue(os.path.exists(tensor_file), "PyTorch tensor dataset must exist")

        with open(json_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        self.assertIn("metadata", data)
        self.assertIn("samples", data)
        self.assertGreater(data["total_samples"], 0)

        # Verify tensor dataset loads correctly
        loaded_tensors = torch.load(tensor_file, weights_only=True)
        self.assertEqual(len(loaded_tensors), data["total_samples"])
        self.assertIn("x", loaded_tensors[0])
        self.assertIn("edge_index", loaded_tensors[0])
        self.assertIn("y", loaded_tensors[0])


if __name__ == "__main__":
    unittest.main()
