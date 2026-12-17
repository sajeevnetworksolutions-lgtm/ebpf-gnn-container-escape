import json
import os
import sys
import unittest
import torch

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from daemon.dataset_corpus import build_and_export_corpus, reconstruct_graph_from_json_record
from gnn_engine.dataset import graph_to_tensors


class TestDatasetCorpus(unittest.TestCase):

    def test_deterministic_export_json_tensor_parity_and_split_purity(self):
        data_dir = os.path.join(BASE_DIR, "data")
        stats1 = build_and_export_corpus(output_dir=data_dir, num_samples_per_vector=50, seed=42)
        self.assertEqual(stats1["total_samples"], 400)
        self.assertEqual(stats1["benign_samples"], 150)
        self.assertEqual(stats1["attack_samples"], 250)

        with open(stats1["json_path"], "r", encoding="utf-8") as f:
            corpus = json.load(f)

        self.assertEqual(corpus["metadata"]["telemetry_source"], "synthetic_simulator")
        self.assertFalse(corpus["metadata"]["is_real_world_capture"])

        tensors = torch.load(stats1["tensor_path"], weights_only=False)
        self.assertEqual(len(tensors), len(corpus["samples"]))

        split_sigs = {"train": set(), "val": set(), "test": set()}
        for rec, ten in zip(corpus["samples"], tensors):
            self.assertEqual(rec["label"], int(ten["y"].item()))
            self.assertEqual(rec["split"], ten["split"])
            split_sigs[rec["split"]].add(rec["signature"])

            # Reconstruct NetworkX graph from JSON and verify tensor parity
            reconstructed = reconstruct_graph_from_json_record(rec)
            recomputed = graph_to_tensors(reconstructed, label=rec["label"], scenario=rec["scenario"])
            self.assertTrue(torch.allclose(recomputed["x"], ten["x"], atol=1e-5))
            self.assertTrue(torch.allclose(recomputed["edge_attr"], ten["edge_attr"], atol=1e-5))
            self.assertTrue(torch.equal(recomputed["edge_index"], ten["edge_index"]))

        # Verify zero signature overlap across train / val / test
        self.assertEqual(len(split_sigs["train"] & split_sigs["val"]), 0)
        self.assertEqual(len(split_sigs["train"] & split_sigs["test"]), 0)
        self.assertEqual(len(split_sigs["val"] & split_sigs["test"]), 0)


if __name__ == "__main__":
    unittest.main()
