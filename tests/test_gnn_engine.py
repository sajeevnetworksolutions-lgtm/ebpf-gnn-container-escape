import os
import sys
import unittest
import torch

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from daemon.events import EventType, SysEvent
from daemon.provenance_dag import ProvenanceDAG
from daemon.telemetry_generator import TelemetryGenerator
from gnn_engine.dataset import (
    EDGE_FEAT_DIM,
    NODE_FEAT_DIM,
    collate_graph_batch,
    compute_graph_signature,
    generate_provenance_dataset,
    graph_to_tensors,
    split_dataset_without_leakage,
)
from gnn_engine.inference import BreakoutInferenceEngine


class TestGnnEngine(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.weights = os.path.join(BASE_DIR, "gnn_engine", "weights", "ebpf_gnn_best.pt")
        cls.engine = BreakoutInferenceEngine(checkpoint_path=cls.weights)

    def test_checkpoint_metadata_and_no_split_leakage(self):
        ckpt = torch.load(self.weights, map_location="cpu", weights_only=False)
        self.assertEqual(ckpt["node_in_dim"], NODE_FEAT_DIM)
        self.assertEqual(ckpt["edge_in_dim"], EDGE_FEAT_DIM)
        self.assertEqual(ckpt["train_val_sig_overlap"], 0)

        ds = generate_provenance_dataset(num_benign=150, num_attacks=150, seed=42)
        tr, va = split_dataset_without_leakage(ds, val_ratio=0.2, seed=42)
        tr_sigs = {compute_graph_signature(g) for g in tr}
        va_sigs = {compute_graph_signature(g) for g in va}
        self.assertEqual(len(tr_sigs & va_sigs), 0)

    def test_no_filename_shortcut_invariance(self):
        """
        Verifies the model does NOT rely on exploit binary names like './dirtypipe':
        renaming an attack binary to '/usr/local/bin/normal_service' must still be detected.
        """
        dag = ProvenanceDAG()
        base_ts = 1_700_000_000_000_000_000
        events = [
            SysEvent(base_ts, 501, 501, 1, 1001, 1001, 0, 4026532005, 4026532005, 4026532005,
                     EventType.EXECVE, 0, 0, 0, "normal_service", "/usr/local/bin/normal_service"),
            SysEvent(base_ts + 1000, 501, 501, 1, 1001, 1001, 0, 4026532005, 4026532005, 4026532005,
                     EventType.VFS_WRITE, 0, 0, 64, "normal_service", "/etc/passwd"),
            SysEvent(base_ts + 2000, 502, 502, 501, 0, 0, 0xFFFFFFFFFFFFFFFF, 4026531840, 4026531840, 4026531840,
                     EventType.EXECVE, 0, 0, 0, "su", "/bin/sh"),
        ]
        for e in events:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(502)
        res = self.engine.predict_subgraph(sg)
        self.assertTrue(res["is_anomalous"])
        self.assertGreaterEqual(res["breakout_score"], 0.85)

    def test_batch_vs_single_inference_consistency(self):
        gen = TelemetryGenerator(seed=123)
        graphs = []
        singles = []
        for fn, lbl in [(gen.generate_nginx_workload, 0), (gen.generate_runc_breakout_exploit, 1)]:
            dag = ProvenanceDAG()
            evs = fn()
            for e in evs:
                dag.add_event(e)
            sg = dag.extract_causal_subgraph(evs[-1].pid)
            graphs.append(graph_to_tensors(sg, label=lbl))
            singles.append(self.engine.predict_subgraph(sg)["breakout_score"])

        x, ei, ea, batch, _ = collate_graph_batch(graphs)
        with torch.no_grad():
            batched = self.engine.model(x, ei, batch, edge_attr=ea, num_graphs=2).squeeze(1).tolist()

        for s, b in zip(singles, batched):
            self.assertAlmostEqual(s, b, places=5)


if __name__ == "__main__":
    unittest.main()
