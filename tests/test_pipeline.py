import os
import sys
import unittest
import torch

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from daemon.events import EventType, RawSysEvent, SysEvent
from daemon.k8s_mitigation import K8sMitigationController
from daemon.provenance_dag import ProvenanceDAG
from daemon.telemetry_generator import TelemetryGenerator
from gnn_engine.dataset import collate_graph_batch, graph_to_tensors
from gnn_engine.inference import BreakoutInferenceEngine
from gnn_engine.model import GraphSAGEAnomalyDetector


class TestEbpfGnnPipeline(unittest.TestCase):

    def setUp(self):
        self.generator = TelemetryGenerator(seed=7)

    def test_raw_event_conversion(self):
        raw = RawSysEvent()
        raw.timestamp_ns = 123456789
        raw.pid = 1001
        raw.comm = b"probe"
        raw.target_path = b"/etc/passwd"
        raw.event_type = EventType.VFS_WRITE
        raw.mnt_ns_id = 4026532000

        event = SysEvent.from_raw(raw, host_mnt_ns=4026531840)
        self.assertEqual(event.pid, 1001)
        self.assertEqual(event.comm, "probe")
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
        model = GraphSAGEAnomalyDetector(node_in_dim=16, edge_in_dim=10, hidden_dim=32, num_layers=2)
        model.eval()

        dag = ProvenanceDAG()
        events = self.generator.generate_nginx_workload()
        for e in events:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(events[-1].pid)

        tensor_data = graph_to_tensors(sg, label=0)
        x_batch, edge_index_batch, edge_attr_batch, batch_vec, _ = collate_graph_batch([tensor_data])

        with torch.no_grad():
            scores = model(x_batch, edge_index_batch, batch_vec, edge_attr=edge_attr_batch, num_graphs=1)

        self.assertEqual(scores.shape, (1, 1))
        self.assertTrue(0.0 <= scores.item() <= 1.0)

    def test_mitre_threat_mapping(self):
        mitigator = K8sMitigationController(dry_run=True, audit_log_path="", verbose=False)

        dag_dirty = ProvenanceDAG()
        evs_dirty = self.generator.generate_dirty_pipe_exploit()
        for e in evs_dirty:
            dag_dirty.add_event(e)
        sg_dirty = dag_dirty.extract_causal_subgraph(evs_dirty[-1].pid)
        threat_dirty = mitigator.classify_mitre_threat(sg_dirty)
        self.assertEqual(threat_dirty.technique_id, "T1068")

        dag_runc = ProvenanceDAG()
        evs_runc = self.generator.generate_runc_breakout_exploit()
        for e in evs_runc:
            dag_runc.add_event(e)
        sg_runc = dag_runc.extract_causal_subgraph(evs_runc[-1].pid)
        threat_runc = mitigator.classify_mitre_threat(sg_runc)
        self.assertEqual(threat_runc.technique_id, "T1611")

    def test_inference_latency(self):
        weights = os.path.join(BASE_DIR, "gnn_engine", "weights", "ebpf_gnn_best.pt")
        engine = BreakoutInferenceEngine(checkpoint_path=weights, threshold=0.70)
        dag = ProvenanceDAG()
        evs = self.generator.generate_dirty_pipe_exploit()
        for e in evs:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(evs[-1].pid)

        res = engine.predict_subgraph(sg)
        self.assertIn("breakout_score", res)
        self.assertIn("latency_ms", res)
        self.assertLess(res["latency_ms"], 25.0)


if __name__ == "__main__":
    unittest.main()
