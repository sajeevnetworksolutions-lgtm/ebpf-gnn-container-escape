"""
eBPF-GNN: Provenance Graph Dataset & Tensor Vectorization
Encodes NetworkX provenance DAGs into PyTorch geometric tensors with node/edge embeddings.
"""

import torch
import numpy as np
import networkx as nx
from typing import List, Dict, Tuple, Any
from daemon.provenance_dag import EntityType, ProvenanceDAG
from daemon.telemetry_generator import TelemetryGenerator


# Sensitive paths indicative of container breakout targets
SENSITIVE_PATHS = {
    "/etc/passwd", "/etc/shadow", "/etc/sudoers",
    "/proc/self/fd", "/proc/1/ns/mnt", "/proc/sys/kernel",
    "/sys/fs/cgroup", "/sys/fs/cgroup/release_agent", "/sys/fs/cgroup/cgroup.procs",
    "/var/run/docker.sock", "/run/containerd/containerd.sock",
    "/etc/cron.d", "/etc/crontab"
}

SHELL_BINARIES = {"/bin/sh", "/bin/bash", "/usr/bin/sh", "/usr/bin/bash", "su", "sudo", "./dirtypipe", "cgroup_esc", "runc_leak"}


def extract_node_features(graph: nx.MultiDiGraph, node_id: str) -> np.ndarray:
    """
    Computes a 16-dimensional feature vector for a graph entity node: phi_V(v) in R^16
    """
    data = graph.nodes[node_id]
    features = np.zeros(16, dtype=np.float32)

    # 1. One-hot Entity Type [0:4]
    etype = data.get("entity_type", EntityType.PROCESS)
    if 0 <= etype < 4:
        features[etype] = 1.0

    # 2. User & Privilege Features [4:7]
    uid = data.get("uid", 1000)
    features[4] = min(uid / 1000.0, 5.0)  # Normalized UID
    features[5] = min(data.get("gid", 1000) / 1000.0, 5.0)
    features[6] = 1.0 if uid == 0 else 0.0  # Is Root

    # 3. Linux Capabilities [7:10]
    cap = data.get("cap_effective", 0)
    features[7] = 1.0 if (cap & 0x0000000000200000) else 0.0  # CAP_SYS_ADMIN
    features[8] = 1.0 if (cap & 0x0000000000001000) else 0.0  # CAP_NET_ADMIN
    features[9] = 1.0 if (cap & 0x0000000000000002) else 0.0  # CAP_DAC_OVERRIDE

    # 4. Namespace Isolation [10:12]
    features[10] = 1.0 if data.get("is_host_ns", False) else 0.0
    features[11] = 1.0 if data.get("mnt_ns_id", 0) == 4026531840 else 0.0

    # 5. Graph Topology Context [12:14]
    features[12] = min(graph.in_degree(node_id) / 10.0, 1.0)
    features[13] = min(graph.out_degree(node_id) / 10.0, 1.0)

    # 6. High-Risk Semantic Indicators [14:16]
    path_or_comm = data.get("path", "") or data.get("comm", "")
    is_sensitive = any(s in path_or_comm for s in SENSITIVE_PATHS)
    is_shell = any(sh in path_or_comm for sh in SHELL_BINARIES)
    features[14] = 1.0 if is_sensitive else 0.0
    features[15] = 1.0 if is_shell else 0.0

    return features


def graph_to_tensors(subgraph: nx.MultiDiGraph, label: int = 0) -> Dict[str, Any]:
    """Converts a NetworkX provenance subgraph into PyTorch tensor representations."""
    nodes = list(subgraph.nodes())
    node_to_idx = {node: i for i, node in enumerate(nodes)}

    if len(nodes) == 0:
        return {
            "x": torch.zeros((0, 16), dtype=torch.float32),
            "edge_index": torch.zeros((2, 0), dtype=torch.long),
            "y": torch.tensor([label], dtype=torch.float32),
            "num_nodes": 0,
        }

    # Node Feature Matrix [N, 16]
    x = np.array([extract_node_features(subgraph, node) for node in nodes], dtype=np.float32)

    # Directed Edge Index [2, E]
    edges = []
    for u, v in subgraph.edges():
        edges.append((node_to_idx[u], node_to_idx[v]))

    # Self-loops if graph has no edges
    if len(edges) == 0:
        edges = [(i, i) for i in range(len(nodes))]

    edge_index = np.array(edges, dtype=np.int64).T

    return {
        "x": torch.tensor(x, dtype=torch.float32),
        "edge_index": torch.tensor(edge_index, dtype=torch.long),
        "y": torch.tensor([label], dtype=torch.float32),
        "num_nodes": len(nodes),
    }


def collate_graph_batch(graphs: List[Dict[str, Any]]) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor]:
    """
    Collates a list of graph dictionaries into a single disjoint block batch:
    Returns (x_batch, edge_index_batch, batch_indices, labels)
    """
    total_x = []
    total_edge_index = []
    batch_indices = []
    labels = []
    node_offset = 0

    for graph_idx, g in enumerate(graphs):
        x = g["x"]
        edge_index = g["edge_index"]
        num_nodes = g["num_nodes"]

        if num_nodes == 0:
            continue

        total_x.append(x)
        total_edge_index.append(edge_index + node_offset)
        batch_indices.append(torch.full((num_nodes,), graph_idx, dtype=torch.long))
        labels.append(g["y"])

        node_offset += num_nodes

    if len(total_x) == 0:
        return (
            torch.zeros((0, 16), dtype=torch.float32),
            torch.zeros((2, 0), dtype=torch.long),
            torch.zeros((0,), dtype=torch.long),
            torch.zeros((0, 1), dtype=torch.float32),
        )

    x_batch = torch.cat(total_x, dim=0)
    edge_index_batch = torch.cat(total_edge_index, dim=1)
    batch_vec = torch.cat(batch_indices, dim=0)
    labels_vec = torch.cat(labels, dim=0).unsqueeze(1)

    return x_batch, edge_index_batch, batch_vec, labels_vec


def generate_provenance_dataset(
    num_benign: int = 600,
    num_attacks: int = 300,
) -> List[Dict[str, Any]]:
    """
    Generates a full synthetic dataset of benign and exploit provenance subgraphs.
    """
    generator = TelemetryGenerator()
    dataset = []

    # 1. Generate Benign Provenance Subgraphs (Class 0)
    for _ in range(num_benign // 3):
        # Nginx
        dag = ProvenanceDAG()
        events = generator.generate_nginx_workload()
        for e in events:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(events[-1].pid)
        if sg and len(sg) > 0:
            dataset.append(graph_to_tensors(sg, label=0))

        # Redis
        dag = ProvenanceDAG()
        events = generator.generate_redis_workload()
        for e in events:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(events[-1].pid)
        if sg and len(sg) > 0:
            dataset.append(graph_to_tensors(sg, label=0))

        # Build job
        dag = ProvenanceDAG()
        events = generator.generate_cron_build_workload()
        for e in events:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(events[-1].pid)
        if sg and len(sg) > 0:
            dataset.append(graph_to_tensors(sg, label=0))

    # 2. Generate Attack & Escape Subgraphs (Class 1)
    for _ in range(num_attacks // 5):
        # Dirty Pipe
        dag = ProvenanceDAG()
        events = generator.generate_dirty_pipe_exploit()
        for e in events:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(events[-1].pid)
        if sg and len(sg) > 0:
            dataset.append(graph_to_tensors(sg, label=1))

        # runc Breakout
        dag = ProvenanceDAG()
        events = generator.generate_runc_breakout_exploit()
        for e in events:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(events[-1].pid)
        if sg and len(sg) > 0:
            dataset.append(graph_to_tensors(sg, label=1))

        # CAP_SYS_ADMIN release_agent
        dag = ProvenanceDAG()
        events = generator.generate_cap_sys_admin_release_agent_exploit()
        for e in events:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(events[-1].pid)
        if sg and len(sg) > 0:
            dataset.append(graph_to_tensors(sg, label=1))

        # Docker Sock
        dag = ProvenanceDAG()
        events = generator.generate_docker_sock_exploit()
        for e in events:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(events[-1].pid)
        if sg and len(sg) > 0:
            dataset.append(graph_to_tensors(sg, label=1))

        # ptrace Injection
        dag = ProvenanceDAG()
        events = generator.generate_ptrace_injection_exploit()
        for e in events:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(events[-1].pid)
        if sg and len(sg) > 0:
            dataset.append(graph_to_tensors(sg, label=1))

    return dataset
