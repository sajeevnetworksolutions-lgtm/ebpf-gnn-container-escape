"""
eBPF-GNN: Real-Time Streaming Subgraph Inference Engine
Evaluates live provenance subgraphs with sub-5ms latency and provides breakout risk assessment.
"""

import time
import os
import torch
import networkx as nx
from typing import Optional, Dict, Any, Tuple
from gnn_engine.model import GraphSAGEAnomalyDetector
from gnn_engine.dataset import graph_to_tensors, SENSITIVE_PATHS


class BreakoutInferenceEngine:
    """Real-time scoring engine for streaming Kubernetes provenance graphs."""

    def __init__(self, checkpoint_path: str = "gnn_engine/weights/ebpf_gnn_best.pt", threshold: float = 0.70, device: str = "cpu"):
        self.device = device
        self.threshold = threshold
        self.model = GraphSAGEAnomalyDetector(node_in_dim=16, hidden_dim=64, num_layers=3, dropout=0.0)

        if os.path.exists(checkpoint_path):
            try:
                checkpoint = torch.load(checkpoint_path, map_location=device, weights_only=False)
            except Exception:
                checkpoint = torch.load(checkpoint_path, map_location=device)
            self.model.load_state_dict(checkpoint["model_state_dict"])
            print(f"[+] Loaded eBPF-GNN model weights from {checkpoint_path}")
        else:
            print(f"[!] Warning: Checkpoint '{checkpoint_path}' not found. Initialized with fresh weights.")

        self.model.to(device)
        self.model.eval()

    def predict_subgraph(self, subgraph: nx.MultiDiGraph) -> Dict[str, Any]:
        """
        Runs real-time inference on a single causal subgraph:
        Returns breakout probability, anomaly flag, latency, and high-risk entities.
        """
        if subgraph is None or len(subgraph.nodes()) == 0:
            return {
                "breakout_score": 0.0,
                "is_anomalous": False,
                "latency_ms": 0.0,
                "num_nodes": 0,
                "num_edges": 0,
                "high_risk_entities": [],
            }

        start_time = time.perf_counter()

        # Convert to tensor
        tensor_data = graph_to_tensors(subgraph, label=0)
        x = tensor_data["x"].to(self.device)
        edge_index = tensor_data["edge_index"].to(self.device)
        batch = torch.zeros(x.size(0), dtype=torch.long, device=self.device)

        # Run GNN forward pass
        with torch.no_grad():
            score_tensor = self.model(x, edge_index, batch, num_graphs=1)
            score = float(score_tensor.item())

        elapsed_ms = (time.perf_counter() - start_time) * 1000.0

        # Identify high-risk entities in the subgraph
        high_risk_entities = []
        for node, data in subgraph.nodes(data=True):
            path_or_comm = data.get("path", "") or data.get("comm", "")
            cap = data.get("cap_effective", 0)
            if any(s in path_or_comm for s in SENSITIVE_PATHS):
                high_risk_entities.append(f"Sensitive Path: {path_or_comm}")
            if cap & 0x0000000000200000:
                high_risk_entities.append("Privilege: CAP_SYS_ADMIN Active")
            if data.get("is_host_ns", False) and data.get("entity_type") == 0:
                high_risk_entities.append(f"Host Execution: PID {node}")

        return {
            "breakout_score": score,
            "is_anomalous": score >= self.threshold,
            "latency_ms": elapsed_ms,
            "num_nodes": len(subgraph.nodes()),
            "num_edges": len(subgraph.edges()),
            "high_risk_entities": list(set(high_risk_entities)),
        }
