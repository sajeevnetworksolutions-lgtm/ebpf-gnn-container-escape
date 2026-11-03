"""
eBPF-GNN: Graph Neural Network Anomaly Engine
Implements inductive GraphSAGE message passing and graph readout classification.
Directly implements Equations 2 & 3 from the research synopsis.
"""

import torch
import torch.nn as nn
import torch.nn.functional as F
from typing import Optional, Tuple


class SAGEConvLayer(nn.Module):
    """
    Inductive GraphSAGE Neighborhood Message Passing Layer (Eq. 2):
    h_v^(k) = sigma( W^(k) * CONCAT( h_v^(k-1), AGGREGATE({h_u^(k-1), u in N(v)}) ) )
    """

    def __init__(self, in_features: int, out_features: int, aggregator: str = "mean", bias: bool = True):
        super(SAGEConvLayer, self).__init__()
        self.in_features = in_features
        self.out_features = out_features
        self.aggregator = aggregator

        # Linear projection for self + neighborhood concatenation (2 * in_features -> out_features)
        self.lin = nn.Linear(in_features * 2, out_features, bias=bias)
        self.norm = nn.LayerNorm(out_features)

        self.reset_parameters()

    def reset_parameters(self):
        nn.init.xavier_uniform_(self.lin.weight)
        if self.lin.bias is not None:
            nn.init.zeros_(self.lin.bias)

    def forward(self, x: torch.Tensor, edge_index: torch.Tensor) -> torch.Tensor:
        """
        x: [N, in_features] - Node feature matrix
        edge_index: [2, E] - Source and destination node indices
        """
        num_nodes = x.size(0)
        src, dst = edge_index[0], edge_index[1]

        # Aggregate incoming neighbor messages for each node
        # Using scatter_add for efficient vectorization
        neighbor_features = x[src]  # [E, in_features]
        aggregated = torch.zeros(num_nodes, self.in_features, device=x.device, dtype=x.dtype)
        degrees = torch.zeros(num_nodes, 1, device=x.device, dtype=x.dtype)

        aggregated.index_add_(0, dst, neighbor_features)
        degrees.index_add_(0, dst, torch.ones(src.size(0), 1, device=x.device, dtype=x.dtype))

        # Mean aggregation: normalize by in-degree (with epsilon to avoid div by zero)
        if self.aggregator == "mean":
            aggregated = aggregated / torch.clamp(degrees, min=1.0)

        # Concatenate self feature with aggregated neighbor representations: [N, 2 * in_features]
        combined = torch.cat([x, aggregated], dim=1)

        # Project and apply non-linear activation (Eq. 2)
        out = self.lin(combined)
        out = self.norm(out)
        return F.relu(out)


class GraphSAGEAnomalyDetector(nn.Module):
    """
    Inductive Temporal Graph Neural Network (TGNN / GraphSAGE)
    for Provenance Subgraph Anomaly & Escape Detection (Eq. 3).
    """

    def __init__(
        self,
        node_in_dim: int = 16,
        hidden_dim: int = 64,
        num_layers: int = 3,
        dropout: float = 0.1,
    ):
        super(GraphSAGEAnomalyDetector, self).__init__()

        self.num_layers = num_layers
        self.dropout = dropout

        # Initial feature projection
        self.input_proj = nn.Linear(node_in_dim, hidden_dim)

        # GraphSAGE Message Passing Convolutional Layers
        self.convs = nn.ModuleList([
            SAGEConvLayer(hidden_dim, hidden_dim, aggregator="mean")
            for _ in range(num_layers)
        ])

        # Multi-Layer Perceptron (MLP) Anomaly Decision Head (Eq. 3)
        self.mlp_head = nn.Sequential(
            nn.Linear(hidden_dim * 2, 64),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(64, 32),
            nn.ReLU(),
            nn.Linear(32, 1),
        )

    def forward(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        batch: torch.Tensor,
        num_graphs: Optional[int] = None,
    ) -> torch.Tensor:
        """
        x: [N, in_dim] - Node features
        edge_index: [2, E] - Directed causal edges
        batch: [N] - Graph membership vector assigning each node to a graph in the batch
        Returns: [B, 1] - Probability Score(G_sub) in [0, 1]
        """
        if num_graphs is None:
            num_graphs = int(batch.max().item()) + 1 if batch.numel() > 0 else 1

        if x.size(0) == 0:
            return torch.zeros((num_graphs, 1), device=x.device)

        # Project input features
        h = F.relu(self.input_proj(x))

        # Iterative message passing (k = 1 to K)
        for conv in self.convs:
            h_new = conv(h, edge_index)
            h = F.dropout(h_new, p=self.dropout, training=self.training)

        # Graph Pooling Readout (Mean + Max pooling combined for structural context)
        mean_pool = torch.zeros(num_graphs, h.size(1), device=x.device)
        counts = torch.zeros(num_graphs, 1, device=x.device)
        mean_pool.index_add_(0, batch, h)
        counts.index_add_(0, batch, torch.ones(batch.size(0), 1, device=x.device))
        mean_pool = mean_pool / torch.clamp(counts, min=1.0)

        # Max pooling
        max_pool = torch.full((num_graphs, h.size(1)), -1e9, device=x.device)
        for i in range(num_graphs):
            mask = (batch == i)
            if mask.sum() > 0:
                max_pool[i] = h[mask].max(dim=0)[0]
            else:
                max_pool[i] = 0.0

        graph_embedding = torch.cat([mean_pool, max_pool], dim=1)  # [B, 2 * hidden_dim]

        # Anomaly Score computation (Eq. 3)
        logits = self.mlp_head(graph_embedding)
        score = torch.sigmoid(logits)
        return score
