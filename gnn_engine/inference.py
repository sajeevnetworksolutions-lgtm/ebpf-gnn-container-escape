"""
eBPF-GNN: Real-Time Streaming Subgraph Inference Engine
Evaluates live provenance subgraphs with sub-5ms latency and provides breakout risk assessment.
"""

import os
import time
from typing import Any, Dict, Optional
import networkx as nx
import torch

from gnn_engine.dataset import EDGE_FEAT_DIM, NODE_FEAT_DIM, SENSITIVE_PATHS, graph_to_tensors
from gnn_engine.model import GraphSAGEAnomalyDetector


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CHECKPOINT_PATH = os.path.join(REPO_ROOT, "gnn_engine", "weights", "ebpf_gnn_best.pt")


def resolve_checkpoint_path(checkpoint_path: Optional[str]) -> str:
    """Resolve checkpoint path inside REPO_ROOT when relative or omitted."""
    if not checkpoint_path:
        return DEFAULT_CHECKPOINT_PATH
    if os.path.isabs(checkpoint_path) or os.path.exists(checkpoint_path):
        return os.path.abspath(checkpoint_path)
    repo_candidate = os.path.join(REPO_ROOT, checkpoint_path)
    if os.path.exists(repo_candidate):
        return os.path.abspath(repo_candidate)
    return os.path.abspath(checkpoint_path)


class BreakoutInferenceEngine:
    """Real-time scoring engine for streaming Kubernetes provenance graphs."""

    def __init__(
        self,
        checkpoint_path: Optional[str] = None,
        threshold: Optional[float] = None,
        device: Optional[str] = None,
    ):
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")
        self.threshold = threshold if threshold is not None else 0.70
        if self.device == "cpu":
            torch.set_num_threads(1)

        resolved_ckpt = resolve_checkpoint_path(checkpoint_path)
        self.checkpoint_path = resolved_ckpt
        self.checkpoint_loaded = False

        node_dim = NODE_FEAT_DIM
        edge_dim = EDGE_FEAT_DIM
        hidden_dim = 64
        num_layers = 3
        state_dict = None

        if os.path.exists(resolved_ckpt):
            checkpoint = torch.load(resolved_ckpt, map_location=self.device, weights_only=True)
            node_dim = int(checkpoint.get("node_in_dim", NODE_FEAT_DIM))
            edge_dim = int(checkpoint.get("edge_in_dim", EDGE_FEAT_DIM))
            hidden_dim = int(checkpoint.get("hidden_dim", 64))
            num_layers = int(checkpoint.get("num_layers", 3))
            if threshold is None and "threshold" in checkpoint:
                self.threshold = float(checkpoint["threshold"])
            state_dict = checkpoint["model_state_dict"]
            self.checkpoint_loaded = True
            print(f"[+] Loaded eBPF-GNN model weights from {resolved_ckpt} (device={self.device})")
        else:
            print(f"[!] Warning: Checkpoint '{resolved_ckpt}' not found. Initialized with fresh weights.")

        self.model = GraphSAGEAnomalyDetector(
            node_in_dim=node_dim,
            edge_in_dim=edge_dim,
            hidden_dim=hidden_dim,
            num_layers=num_layers,
            dropout=0.0,
        )
        if state_dict is not None:
            self.model.load_state_dict(state_dict)

        self.model.to(self.device)
        self.model.eval()

    def predict_subgraph(self, subgraph: Optional[nx.MultiDiGraph]) -> Dict[str, Any]:
        """
        Runs real-time inference on a single causal subgraph:
        Returns breakout probability, anomaly flag, latency, and high-risk indicators.
        """
        if subgraph is None or not isinstance(subgraph, nx.MultiDiGraph) or len(subgraph.nodes()) == 0:
            return {
                "breakout_score": 0.0,
                "is_anomalous": False,
                "latency_ms": 0.0,
                "num_nodes": 0,
                "num_edges": 0,
                "high_risk_entities": [],
            }

        start_time = time.perf_counter()

        tensor_data = graph_to_tensors(subgraph, label=0)
        x = torch.nan_to_num(tensor_data["x"].to(self.device), nan=0.0, posinf=1.0, neginf=0.0)
        edge_index = tensor_data["edge_index"].to(self.device)
        edge_attr = torch.nan_to_num(tensor_data["edge_attr"].to(self.device), nan=0.0, posinf=1.0, neginf=0.0)
        batch = torch.zeros(x.size(0), dtype=torch.long, device=self.device)

        with torch.inference_mode():
            score_tensor = self.model(x, edge_index, batch, edge_attr=edge_attr, num_graphs=1)
            score = float(score_tensor.item())
        if not (0.0 <= score <= 1.0):
            score = 0.0

        elapsed_ms = (time.perf_counter() - start_time) * 1000.0

        high_risk_entities = []
        for node, data in subgraph.nodes(data=True):
            path_val = str(data.get("path", "") or "")
            try:
                cap = int(data.get("cap_effective", 0))
            except (TypeError, ValueError):
                cap = 0
            if any(s in path_val for s in SENSITIVE_PATHS):
                high_risk_entities.append(f"Sensitive Path: {path_val}")
            if cap & 0x0000000000200000:
                high_risk_entities.append("Privilege: CAP_SYS_ADMIN Active")
            if cap & 0x0000000000080000:
                high_risk_entities.append("Privilege: CAP_SYS_PTRACE Active")
            if data.get("is_host_ns", False) and data.get("entity_type") == 0:
                high_risk_entities.append(f"Host Execution: {node}")

        return {
            "breakout_score": score,
            "is_anomalous": score >= self.threshold,
            "latency_ms": elapsed_ms,
            "num_nodes": len(subgraph.nodes()),
            "num_edges": len(subgraph.edges()),
            "high_risk_entities": sorted(set(high_risk_entities)),
        }
