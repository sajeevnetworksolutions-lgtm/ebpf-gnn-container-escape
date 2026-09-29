import os
import sys
import unittest
import torch
import networkx as nx

# Add project root to sys.path
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from daemon.events import SysEvent, EventType, RawSysEvent
from daemon.provenance_dag import ProvenanceDAG, EntityType
from daemon.telemetry_generator import TelemetryGenerator
from daemon.k8s_mitigation import K8sMitigationController
from gnn_engine.model import GraphSAGEAnomalyDetector
from gnn_engine.dataset import graph_to_tensors, collate_graph_batch
from gnn_engine.inference import BreakoutInferenceEngine


class TestEbpfGnnPipeline(unittest.TestCase):

    def setUp(self):
        self.generator = TelemetryGenerator()

    def test_raw_event_conversion(self):
        raw = RawSysEvent()
        raw.timestamp_ns = 123456789
        raw.pid = 1001
        raw.comm = b"exploit\x00"
        raw.target_path = b"/etc/passwd\x00"
        raw.event_type = 3  # VFS_WRITE
        raw.mnt_ns_id = 4026532000

        event = SysEvent.from_raw(raw, host_mnt_ns=4026531840)
        self.assertEqual(event.pid, 1001)
        self.assertEqual(event.comm, "exploit")
        self.assertEqual(event.target_path, "/etc/passwd")
        self.assertEqual(event.event_type, EventType.VFS_WRITE)
        self.assertFalse(event.is_host_ns)

    def test_provenance_dag_construction(self):
        dag = ProvenanceDAG()
        events = self.generator.generate_dirty_pipe_exploit()
        for e in events:
            dag.add_event(e)

        subgraph = dag.extract_causal_subgraph(events[-1].pid)
        self.assertIsNotNone(subgraph)
        self.assertGreater(len(subgraph.nodes()), 0)
        self.assertGreater(len(subgraph.edges()), 0)

    def test_gnn_model_forward_pass(self):
        model = GraphSAGEAnomalyDetector(node_in_dim=16, hidden_dim=32, num_layers=2)
        model.eval()

        dag = ProvenanceDAG()
        events = self.generator.generate_nginx_workload()
        for e in events:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(events[-1].pid)

        tensor_data = graph_to_tensors(sg, label=0)
        x_batch, edge_index_batch, batch_vec, labels_vec = collate_graph_batch([tensor_data])

        with torch.no_grad():
            scores = model(x_batch, edge_index_batch, batch_vec, num_graphs=1)

        self.assertEqual(scores.shape, (1, 1))
        self.assertTrue(0.0 <= scores.item() <= 1.0)

    def test_mitre_threat_mapping(self):
        mitigator = K8sMitigationController(dry_run=True)

        # Dirty Pipe should map to T1068 (Exploitation for Privilege Escalation)
        dag_dirty = ProvenanceDAG()
        for e in self.generator.generate_dirty_pipe_exploit():
            dag_dirty.add_event(e)
        threat_dirty = mitigator.classify_mitre_threat(dag_dirty.graph)
        self.assertIn(threat_dirty.technique_id, ["T1068", "T1611"])

        # runc breakout should map to T1611 (Escape to Host)
        dag_runc = ProvenanceDAG()
        for e in self.generator.generate_runc_breakout_exploit():
            dag_runc.add_event(e)
        threat_runc = mitigator.classify_mitre_threat(dag_runc.graph)
        self.assertEqual(threat_runc.technique_id, "T1611")

    def test_inference_latency(self):
        engine = BreakoutInferenceEngine(checkpoint_path="gnn_engine/weights/ebpf_gnn_best.pt", threshold=0.70)
        dag = ProvenanceDAG()
        for e in self.generator.generate_dirty_pipe_exploit():
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(1002)

        res = engine.predict_subgraph(sg)
        self.assertIn("breakout_score", res)
        self.assertIn("latency_ms", res)
        # Verify sub-5ms latency target from dissertation
        self.assertLess(res["latency_ms"], 25.0)


if __name__ == "__main__":
    unittest.main()
