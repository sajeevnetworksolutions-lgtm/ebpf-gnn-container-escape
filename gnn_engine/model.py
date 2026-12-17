"""
eBPF-GNN: Graph Neural Network Anomaly Engine
Implements inductive edge-conditioned GraphSAGE message passing and graph readout
classification per Equations 1, 2, and 3 of the research baseline.
"""

from typing import Optional
import torch
import torch.nn as nn
import torch.nn.functional as F


class SAGEConvLayer(nn.Module):
    """
    Inductive Edge-Conditioned GraphSAGE Neighborhood Message Passing Layer (Eq. 2):
    m_{u->v}^(k) = ReLU( W_msg^(k) * CONCAT(h_u^(k-1), phi_E(e_{uv})) )
    h_v^(k) = sigma( W^(k) * CONCAT(h_v^(k-1), AGGREGATE_k({m_{u->v}^(k), u in N(v)})) )
    """

    def __init__(
        self,
        in_features: int,
        out_features: int,
        edge_dim: int = 10,
        aggregator: str = "mean",
        bias: bool = True,
    ):
        super().__init__()
        self.in_features = in_features
        self.out_features = out_features
        self.edge_dim = edge_dim
        self.aggregator = aggregator

        self.edge_proj = nn.Linear(edge_dim, in_features, bias=False)
        self.lin = nn.Linear(in_features * 2, out_features, bias=bias)
        self.norm = nn.LayerNorm(out_features)
        self.reset_parameters()

    def reset_parameters(self):
        nn.init.xavier_uniform_(self.edge_proj.weight)
        nn.init.xavier_uniform_(self.lin.weight)
        if self.lin.bias is not None:
            nn.init.zeros_(self.lin.bias)

    def forward(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        edge_attr: Optional[torch.Tensor] = None,
    ) -> torch.Tensor:
        """
        x: [N, in_features]
        edge_index: [2, E]
        edge_attr: [E, edge_dim] or None
        """
        num_nodes = x.size(0)
        if num_nodes == 0:
            return x.new_zeros((0, self.out_features))

        if edge_index.numel() == 0:
            aggregated = x.new_zeros((num_nodes, self.in_features))
        else:
            src, dst = edge_index[0], edge_index[1]
            neighbor_features = x[src]
            if edge_attr is not None and edge_attr.size(0) == src.size(0):
                neighbor_features = F.relu(neighbor_features + self.edge_proj(edge_attr))

            aggregated = x.new_zeros((num_nodes, self.in_features))
            degrees = x.new_zeros((num_nodes, 1))
            aggregated.index_add_(0, dst, neighbor_features)
            degrees.index_add_(0, dst, x.new_ones((src.size(0), 1)))

            if self.aggregator == "mean":
                aggregated = aggregated / torch.clamp(degrees, min=1.0)

        combined = torch.cat([x, aggregated], dim=1)
        out = self.lin(combined)
        out = self.norm(out)
        return F.relu(out)


class GraphSAGEAnomalyDetector(nn.Module):
    """
    Inductive Temporal/Edge-Conditioned GraphSAGE Anomaly Detector
    for Provenance Subgraph Breakout Classification (Eq. 2 & Eq. 3).
    """

    def __init__(
        self,
        node_in_dim: int = 16,
        edge_in_dim: int = 10,
        hidden_dim: int = 64,
        num_layers: int = 3,
        dropout: float = 0.1,
    ):
        super().__init__()
        self.node_in_dim = node_in_dim
        self.edge_in_dim = edge_in_dim
        self.hidden_dim = hidden_dim
        self.num_layers = num_layers
        self.dropout = dropout

        self.input_proj = nn.Linear(node_in_dim, hidden_dim)
        self.convs = nn.ModuleList([
            SAGEConvLayer(hidden_dim, hidden_dim, edge_dim=edge_in_dim, aggregator="mean")
            for _ in range(num_layers)
        ])

        self.mlp_head = nn.Sequential(
            nn.Linear(hidden_dim * 2, 64),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(64, 32),
            nn.ReLU(),
            nn.Linear(32, 1),
        )

    def forward_logits(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        batch: torch.Tensor,
        edge_attr: Optional[torch.Tensor] = None,
        num_graphs: Optional[int] = None,
    ) -> torch.Tensor:
        if num_graphs is None:
            num_graphs = int(batch.max().item()) + 1 if batch.numel() > 0 else 1

        if x.size(0) == 0:
            return x.new_full((num_graphs, 1), -20.0)

        h = F.relu(self.input_proj(x))
        for conv in self.convs:
            h_new = conv(h, edge_index, edge_attr=edge_attr)
            h = h + F.dropout(h_new, p=self.dropout, training=self.training)

        # Vectorized Mean Pooling
        mean_pool = x.new_zeros((num_graphs, h.size(1)))
        counts = x.new_zeros((num_graphs, 1))
        mean_pool.index_add_(0, batch, h)
        counts.index_add_(0, batch, x.new_ones((batch.size(0), 1)))
        mean_pool = mean_pool / torch.clamp(counts, min=1.0)

        # Vectorized Max Pooling via scatter_reduce_ (zero Python loops)
        idx = batch.unsqueeze(1).expand(-1, h.size(1))
        max_pool = x.new_zeros((num_graphs, h.size(1)))
        max_pool.scatter_reduce_(0, idx, h, reduce="amax", include_self=False)

        graph_embedding = torch.cat([mean_pool, max_pool], dim=1)
        return self.mlp_head(graph_embedding)

    def forward(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        batch: torch.Tensor,
        edge_attr: Optional[torch.Tensor] = None,
        num_graphs: Optional[int] = None,
    ) -> torch.Tensor:
        """
        Returns breakout probability Score(G_sub) in [0, 1] (Eq. 3).
        """
        logits = self.forward_logits(
            x, edge_index, batch, edge_attr=edge_attr, num_graphs=num_graphs
        )
        return torch.sigmoid(logits)
