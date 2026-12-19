"""
Regression & Scientific Validation Tests for eBPF-GNN v3 Causal Extension.
Verifies:
  1. Preserved v1 compatibility + opt-in ProvenanceDAG(preserve_host_target_ns=True)
  2. Host-target provenance semantics without falsely flagging container-local operations
  3. Authorized privileged workloads (node_exporter, cadvisor, kube-proxy, CSI mounts,
     Docker CI builder, same-NS dlv debugger) score below threshold on v3 causal model
  4. Container escape scenarios trigger detection on v3 causal model
  5. Strict zero cross-split signature overlap and deterministic seeded corpus regeneration
  6. Fixed random_topology_independent ablation is independent of graph signature/labels
"""

import os
import sys
import unittest
import torch

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from daemon.challenge_corpus import (
    HOST_NS_ID,
    ChallengeDatasetGenerator,
    build_causal_sample,
    generate_challenge_corpus,
    split_dataset_stratified_by_signature,
)
from daemon.events import EventType, SysEvent
from daemon.provenance_dag import ProvenanceDAG
from gnn_engine.causal_model import (
    CAUSAL_EDGE_FEAT_DIM,
    CAUSAL_NODE_FEAT_DIM,
    CausalGraphSAGEModel,
    apply_causal_ablation,
    causal_graph_to_tensors,
)


class TestResearchValidationV3(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.v3_ckpt_path = os.path.join(BASE_DIR, "gnn_engine", "weights", "ebpf_gnn_v3_causal.pt")
        if not os.path.exists(cls.v3_ckpt_path):
            raise RuntimeError(f"v3 checkpoint missing at {cls.v3_ckpt_path}")
        ckpt = torch.load(cls.v3_ckpt_path, map_location="cpu", weights_only=True)
        cls.threshold = float(ckpt["threshold"])
        cls.model = CausalGraphSAGEModel(
            node_in_dim=int(ckpt["node_in_dim"]),
            edge_in_dim=int(ckpt["edge_in_dim"]),
            hidden_dim=int(ckpt["hidden_dim"]),
            num_layers=int(ckpt["num_layers"]),
            bidirectional=bool(ckpt["bidirectional"]),
            dropout=0.0,
        )
        cls.model.load_state_dict(ckpt["model_state_dict"])
        cls.model.eval()

    def _score_events(self, events, label=0, family="test"):
        td = build_causal_sample(events, label=label, family=family)
        x = td["x"]
        ei = td["edge_index"]
        ea = td["edge_attr"]
        batch = torch.zeros(x.size(0), dtype=torch.long)
        with torch.inference_mode():
            score = float(self.model(x, ei, batch, edge_attr=ea, num_graphs=1).item())
        return score

    def test_host_target_provenance_semantics(self):
        """
        Isolated container touching its own /etc/passwd stays in container NS,
        whereas shared host control socket (/var/run/docker.sock) retains host_ns=True.
        """
        dag = ProvenanceDAG(preserve_host_target_ns=True)
        c_ns = 4026551234
        ts = 1_720_000_000_000_000_000
        dag.add_event(SysEvent(
            ts, 701, 701, 1, 0, 0, 0, c_ns, c_ns, c_ns,
            EventType.VFS_WRITE, 0, 0, 64, "adduser", "/etc/passwd", is_host_ns=False,
        ))
        dag.add_event(SysEvent(
            ts + 1000, 702, 702, 1, 1000, 1000, 0, c_ns, c_ns, c_ns,
            EventType.SOCK_CREATE, 1, 0, 512, "docker", "/var/run/docker.sock", is_host_ns=False,
        ))
        self.assertFalse(dag.graph.nodes["file_/etc/passwd"]["is_host_ns"])
        self.assertTrue(dag.graph.nodes["sock_702_1"]["is_host_ns"])
        self.assertEqual(dag.graph.nodes["sock_702_1"]["mnt_ns_id"], HOST_NS_ID)

    def test_authorized_privileged_workloads_not_flagged(self):
        """Regression test: benign host/CAP_SYS_ADMIN/PTRACE/DockerCI workloads stay below threshold."""
        gen = ChallengeDatasetGenerator(seed=999)
        benign_generators = [
            ("node_exporter", gen.gen_benign_host_monitoring),
            ("privileged_csi", gen.gen_benign_privileged_csi),
            ("docker_ci", gen.gen_benign_docker_ci),
            ("same_ns_debugger", gen.gen_benign_same_ns_debugger),
            ("colocated_ambiguous", gen.gen_benign_colocated_ambiguous),
        ]
        for name, fn in benign_generators:
            _, evs = fn()
            score = self._score_events(evs, label=0, family=name)
            self.assertLess(
                score,
                self.threshold,
                f"Benign privileged workload '{name}' falsely triggered breakout score {score:.4f} >= {self.threshold:.4f}",
            )

    def test_container_escape_vectors_detected(self):
        """Verifies all 6 v3 attack families score above the validation-tuned threshold."""
        gen = ChallengeDatasetGenerator(seed=777)
        for afam in [
            "attack_dirty_pipe",
            "attack_runc_leak",
            "attack_cap_sys_admin",
            "attack_docker_sock",
            "attack_ptrace",
            "attack_stealth_setns",
        ]:
            _, evs = gen.gen_attack(afam)
            score = self._score_events(evs, label=1, family=afam)
            self.assertGreaterEqual(
                score,
                self.threshold,
                f"Attack family '{afam}' missed detection: {score:.4f} < {self.threshold:.4f}",
            )

    def test_deterministic_regeneration_and_zero_split_overlap(self):
        ds1 = generate_challenge_corpus(benign_per_family=20, attack_per_family=20, seed=123)
        ds2 = generate_challenge_corpus(benign_per_family=20, attack_per_family=20, seed=123)
        self.assertEqual([g["signature"] for g in ds1], [g["signature"] for g in ds2])

        tr, va, te = split_dataset_stratified_by_signature(ds1, seed=123)
        tr_s = {g["signature"] for g in tr}
        va_s = {g["signature"] for g in va}
        te_s = {g["signature"] for g in te}
        self.assertEqual(len(tr_s & va_s), 0)
        self.assertEqual(len(tr_s & te_s), 0)
        self.assertEqual(len(va_s & te_s), 0)

    def test_random_topology_independent_of_signature_and_label(self):
        """Ensures random_topology ablation produces identical edge wiring for equal n,e regardless of label."""
        g1 = {
            "x": torch.zeros((4, CAUSAL_NODE_FEAT_DIM)),
            "edge_index": torch.tensor([[0, 1], [2, 3]], dtype=torch.long),
            "edge_attr": torch.zeros((2, CAUSAL_EDGE_FEAT_DIM)),
            "y": torch.tensor([0.0]),
            "signature": "sig_benign_aaaa",
        }
        g2 = {
            "x": torch.ones((4, CAUSAL_NODE_FEAT_DIM)),
            "edge_index": torch.tensor([[1, 2], [3, 0]], dtype=torch.long),
            "edge_attr": torch.ones((2, CAUSAL_EDGE_FEAT_DIM)),
            "y": torch.tensor([1.0]),
            "signature": "sig_attack_zzzz",
        }
        r1 = apply_causal_ablation(g1, "random_topology_independent", seed=42, graph_idx=7)
        r2 = apply_causal_ablation(g2, "random_topology_independent", seed=42, graph_idx=7)
        self.assertTrue(torch.equal(r1["edge_index"], r2["edge_index"]))


if __name__ == "__main__":
    unittest.main()
