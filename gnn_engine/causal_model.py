"""
eBPF-GNN v3 Research Extension: Causal Cross-Boundary Edge Features & Bidirectional GraphSAGE.
Preserves v1 gnn_engine/model.py and gnn_engine/weights/ebpf_gnn_best.pt untouched while providing
structurally justified bidirectional message passing and explicit boundary-crossing edge attributes.
"""

import hashlib
import random
from typing import Any, Dict, List, Optional, Tuple

import networkx as nx
import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

from gnn_engine.dataset import (
    EDGE_FEAT_DIM,
    NODE_FEAT_DIM,
    extract_edge_features,
    extract_node_features,
)

CAUSAL_NODE_FEAT_DIM = NODE_FEAT_DIM  # 16
CAUSAL_EDGE_FEAT_DIM = EDGE_FEAT_DIM + 4  # 14


def extract_causal_edge_features(
    graph: nx.MultiDiGraph,
    u: str,
    v: str,
    edge_data: Dict[str, Any],
) -> np.ndarray:
    """
    Computes a 14-dimensional causal provenance edge embedding:
      [0:10]  Base syscall event type, log(bytes), log(duration)
      [10]    cross_ns_transition: src and dst have distinct valid mount namespaces
      [11]    iso_to_host_boundary: isolated source acting on host-NS target
      [12]    priv_escalation_edge: uid > 0 -> uid == 0 or unprivileged -> capability-bearing target
      [13]    same_ns_edge: src and dst share the exact same valid mount namespace
    """
    base = extract_edge_features(edge_data)
    out = np.zeros(CAUSAL_EDGE_FEAT_DIM, dtype=np.float32)
    out[:EDGE_FEAT_DIM] = base

    src_data = graph.nodes[u]
    dst_data = graph.nodes[v]
    try:
        src_ns = int(src_data.get("mnt_ns_id", 0) or 0)
    except (TypeError, ValueError):
        src_ns = 0
    try:
        dst_ns = int(dst_data.get("mnt_ns_id", 0) or 0)
    except (TypeError, ValueError):
        dst_ns = 0

    src_host = bool(src_data.get("is_host_ns", False))
    dst_host = bool(dst_data.get("is_host_ns", False))

    try:
        src_uid = int(src_data.get("uid", 1000))
    except (TypeError, ValueError):
        src_uid = 1000
    try:
        dst_uid = int(dst_data.get("uid", 1000))
    except (TypeError, ValueError):
        dst_uid = 1000
    try:
        src_cap = int(src_data.get("cap_effective", 0))
    except (TypeError, ValueError):
        src_cap = 0
    try:
        dst_cap = int(dst_data.get("cap_effective", 0))
    except (TypeError, ValueError):
        dst_cap = 0

    same_valid_ns = src_ns > 0 and dst_ns > 0 and src_ns == dst_ns
    cross_valid_ns = src_ns > 0 and dst_ns > 0 and src_ns != dst_ns
    iso_to_host = (not src_host) and dst_host
    priv_gain = (src_uid > 0 and dst_uid == 0) or (src_cap == 0 and dst_cap != 0)

    out[10] = 1.0 if cross_valid_ns else 0.0
    out[11] = 1.0 if iso_to_host else 0.0
    out[12] = 1.0 if priv_gain else 0.0
    out[13] = 1.0 if same_valid_ns else 0.0
    return np.nan_to_num(out, nan=0.0, posinf=1.0, neginf=0.0)


def causal_graph_to_tensors(
    subgraph: nx.MultiDiGraph,
    label: int = 0,
    scenario: str = "unknown",
    family: str = "unknown",
) -> Dict[str, Any]:
    """Converts a NetworkX provenance DAG into 16-dim node and 14-dim causal edge tensors."""
    nodes = list(subgraph.nodes())
    node_to_idx = {node: i for i, node in enumerate(nodes)}

    if len(nodes) == 0:
        return {
            "x": torch.zeros((0, CAUSAL_NODE_FEAT_DIM), dtype=torch.float32),
            "edge_index": torch.zeros((2, 0), dtype=torch.long),
            "edge_attr": torch.zeros((0, CAUSAL_EDGE_FEAT_DIM), dtype=torch.float32),
            "y": torch.tensor([label], dtype=torch.float32),
            "num_nodes": 0,
            "scenario": scenario,
            "family": family,
        }

    x = np.array([extract_node_features(subgraph, n) for n in nodes], dtype=np.float32)

    edges: List[Tuple[int, int]] = []
    edge_attrs: List[np.ndarray] = []
    for u, v, edata in subgraph.edges(data=True):
        edges.append((node_to_idx[u], node_to_idx[v]))
        edge_attrs.append(extract_causal_edge_features(subgraph, u, v, edata))

    if len(edges) == 0:
        edges = [(i, i) for i in range(len(nodes))]
        edge_attrs = [np.zeros(CAUSAL_EDGE_FEAT_DIM, dtype=np.float32) for _ in range(len(nodes))]

    edge_index = np.array(edges, dtype=np.int64).T
    edge_attr = np.array(edge_attrs, dtype=np.float32)
    return {
        "x": torch.from_numpy(x),
        "edge_index": torch.from_numpy(edge_index),
        "edge_attr": torch.from_numpy(edge_attr),
        "y": torch.tensor([label], dtype=torch.float32),
        "num_nodes": len(nodes),
        "scenario": scenario,
        "family": family,
    }


def compute_causal_graph_signature(g: Dict[str, Any]) -> str:
    """
    Computes an order-invariant signature including both node features AND oriented edge-endpoint
    triplets (src_feat, edge_feat, dst_feat). Prevents isomorphic-node pairs with different wiring
    from collapsing into one signature while grouping identical structural replays cleanly.
    """
    x_list = [[round(float(v), 3) for v in row] for row in g["x"].tolist()]
    x_rows = sorted(tuple(r) for r in x_list)
    ei = g["edge_index"]
    ea = g["edge_attr"]
    triplets = []
    for idx in range(ei.size(1)):
        u = int(ei[0, idx].item())
        v = int(ei[1, idx].item())
        e_row = tuple(round(float(val), 3) for val in ea[idx].tolist())
        triplets.append((tuple(x_list[u]), e_row, tuple(x_list[v])))
    triplets.sort()
    payload = repr((x_rows, triplets, int(g["y"].item()))).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class CausalSAGEConvLayer(nn.Module):
    """
    Bidirectional edge-conditioned GraphSAGE layer.
    In syscall DAGs (process -> file/socket/target), targets frequently have zero out-degree.
    Using distinct forward (src->dst) and reverse (dst->src) projections allows a process node
    to receive target sensitivity context back while preserving causal direction asymmetry.
    """

    def __init__(
        self,
        in_dim: int,
        out_dim: int,
        edge_dim: int = CAUSAL_EDGE_FEAT_DIM,
        bidirectional: bool = True,
        dropout: float = 0.1,
    ):
        super().__init__()
        self.bidirectional = bidirectional
        self.lin_self = nn.Linear(in_dim, out_dim)
        self.lin_fwd = nn.Linear(in_dim, out_dim, bias=False)
        self.edge_gate_fwd = nn.Linear(edge_dim, in_dim)
        if bidirectional:
            self.lin_rev = nn.Linear(in_dim, out_dim, bias=False)
            self.edge_gate_rev = nn.Linear(edge_dim, in_dim)
        self.norm = nn.LayerNorm(out_dim)
        self.dropout = nn.Dropout(dropout)

    def _aggregate_direction(
        self,
        x: torch.Tensor,
        src: torch.Tensor,
        dst: torch.Tensor,
        edge_attr: Optional[torch.Tensor],
        gate_layer: nn.Linear,
        proj_layer: nn.Linear,
    ) -> torch.Tensor:
        num_nodes = x.size(0)
        msg = x[src]
        if edge_attr is not None and edge_attr.size(0) > 0:
            msg = msg * torch.sigmoid(gate_layer(edge_attr))

        agg = torch.zeros((num_nodes, x.size(1)), device=x.device, dtype=x.dtype)
        agg.index_add_(0, dst, msg)
        deg = torch.zeros((num_nodes, 1), device=x.device, dtype=x.dtype)
        deg.index_add_(0, dst, torch.ones((dst.size(0), 1), device=x.device, dtype=x.dtype))
        return proj_layer(agg / deg.clamp(min=1.0))

    def forward(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        edge_attr: Optional[torch.Tensor] = None,
    ) -> torch.Tensor:
        out = self.lin_self(x)
        if edge_index.size(1) > 0:
            src, dst = edge_index[0], edge_index[1]
            out = out + self._aggregate_direction(x, src, dst, edge_attr, self.edge_gate_fwd, self.lin_fwd)
            if self.bidirectional:
                out = out + self._aggregate_direction(x, dst, src, edge_attr, self.edge_gate_rev, self.lin_rev)
        out = self.norm(out)
        out = F.silu(out)
        return self.dropout(out)


class CausalGraphSAGEModel(nn.Module):
    """3-layer Bidirectional Edge-Conditioned GraphSAGE for Container Provenance Classification."""

    def __init__(
        self,
        node_in_dim: int = CAUSAL_NODE_FEAT_DIM,
        edge_in_dim: int = CAUSAL_EDGE_FEAT_DIM,
        hidden_dim: int = 64,
        num_layers: int = 3,
        bidirectional: bool = True,
        dropout: float = 0.1,
    ):
        super().__init__()
        self.node_in_dim = node_in_dim
        self.edge_in_dim = edge_in_dim
        self.hidden_dim = hidden_dim
        self.num_layers = num_layers
        self.bidirectional = bidirectional

        self.input_proj = nn.Linear(node_in_dim, hidden_dim)
        self.convs = nn.ModuleList([
            CausalSAGEConvLayer(
                hidden_dim,
                hidden_dim,
                edge_dim=edge_in_dim,
                bidirectional=bidirectional,
                dropout=dropout,
            )
            for _ in range(num_layers)
        ])
        self.classifier = nn.Sequential(
            nn.Linear(hidden_dim * 2, hidden_dim),
            nn.SiLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim, 1),
        )

    def _global_mean_max_pool(
        self,
        h: torch.Tensor,
        batch: torch.Tensor,
        num_graphs: int,
    ) -> torch.Tensor:
        mean_pool = torch.zeros((num_graphs, h.size(1)), device=h.device, dtype=h.dtype)
        counts = torch.zeros((num_graphs, 1), device=h.device, dtype=h.dtype)
        mean_pool.index_add_(0, batch, h)
        counts.index_add_(0, batch, torch.ones((h.size(0), 1), device=h.device, dtype=h.dtype))
        mean_pool = mean_pool / counts.clamp(min=1.0)

        max_pool = torch.full((num_graphs, h.size(1)), -1e9, device=h.device, dtype=h.dtype)
        max_pool.scatter_reduce_(
            0,
            batch.unsqueeze(1).expand(-1, h.size(1)),
            h,
            reduce="amax",
            include_self=True,
        )
        max_pool = torch.where(counts > 0, max_pool, torch.zeros_like(max_pool))
        return torch.cat([mean_pool, max_pool], dim=-1)

    def forward_logits(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        batch: torch.Tensor,
        edge_attr: Optional[torch.Tensor] = None,
        num_graphs: Optional[int] = None,
    ) -> torch.Tensor:
        if x.size(0) == 0:
            return torch.zeros((num_graphs or 1, 1), device=x.device, dtype=x.dtype)
        if num_graphs is None:
            num_graphs = int(batch.max().item()) + 1 if batch.numel() > 0 else 1

        h = F.silu(self.input_proj(x))
        for conv in self.convs:
            h = conv(h, edge_index, edge_attr) + h

        graph_emb = self._global_mean_max_pool(h, batch, num_graphs)
        return self.classifier(graph_emb)

    def forward(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        batch: torch.Tensor,
        edge_attr: Optional[torch.Tensor] = None,
        num_graphs: Optional[int] = None,
    ) -> torch.Tensor:
        return torch.sigmoid(self.forward_logits(x, edge_index, batch, edge_attr, num_graphs))


def apply_causal_ablation(
    g: Dict[str, Any],
    mode: str,
    seed: int,
    graph_idx: int = 0,
) -> Dict[str, Any]:
    """
    Applies strictly leakage-free ablation masks to a causal graph tensor dict.
    Notice: random_topology uses seed + graph_idx completely independent of g['signature'] or label.
    """
    out = {k: v for k, v in g.items()}
    x = g["x"].clone()
    ei = g["edge_index"].clone()
    ea = g["edge_attr"].clone()

    if mode == "without_causal_edge_flags":
        ea[:, 10:] = 0.0
    elif mode == "without_edge_features":
        ea.zero_()
    elif mode == "without_host_ns":
        x[:, 10:12] = 0.0
        if ea.size(1) >= 14:
            ea[:, 10] = 0.0
            ea[:, 11] = 0.0
            ea[:, 13] = 0.0
    elif mode == "without_capabilities":
        x[:, 7:10] = 0.0
        if ea.size(1) >= 13:
            ea[:, 12] = 0.0
    elif mode == "without_sensitive_path":
        x[:, 14] = 0.0
    elif mode == "without_message_passing":
        ei = torch.zeros((2, 0), dtype=torch.long)
        ea = torch.zeros((0, ea.size(1)), dtype=torch.float32)
    elif mode == "random_topology_independent":
        # Strictly independent of g['signature'], scenario, and g['y']!
        n = x.size(0)
        e = ei.size(1)
        if n > 1 and e > 0:
            rng = random.Random(seed * 1_000_003 + graph_idx * 97 + n)
            srcs = [rng.randrange(n) for _ in range(e)]
            dsts = [rng.randrange(n) for _ in range(e)]
            ei = torch.tensor([srcs, dsts], dtype=torch.long)

    out["x"] = x
    out["edge_index"] = ei
    out["edge_attr"] = ea
    return out
