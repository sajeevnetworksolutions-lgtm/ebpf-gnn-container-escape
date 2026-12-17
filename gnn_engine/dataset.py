"""
eBPF-GNN: Provenance Graph Dataset & Tensor Vectorization
Encodes NetworkX provenance DAGs into PyTorch tensors with node (phi_V in R^16)
and edge (phi_E in R^10) embeddings per Equation 1 of the research baseline.
"""

import hashlib
import math
import random
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple
import networkx as nx
import numpy as np
import torch

from daemon.events import EventType
from daemon.provenance_dag import EntityType, ProvenanceDAG
from daemon.telemetry_generator import TelemetryGenerator


# Generic OS/container security boundary paths (no exploit binary name shortcuts)
SENSITIVE_PATHS = {
    "/etc/passwd", "/etc/shadow", "/etc/sudoers",
    "/proc/self/fd", "/proc/1/ns/mnt", "/proc/sys/kernel",
    "/sys/fs/cgroup/release_agent", "/sys/fs/cgroup/cgroup.procs",
    "/var/run/docker.sock", "/run/containerd/containerd.sock",
    "/etc/cron.d", "/etc/crontab",
}

SHELL_BINARIES = {"/bin/sh", "/bin/bash", "/usr/bin/sh", "/usr/bin/bash", "/bin/dash", "su", "sudo"}

NODE_FEAT_DIM = 16
EDGE_FEAT_DIM = 10


def extract_node_features(graph: nx.MultiDiGraph, node_id: str) -> np.ndarray:
    """
    Computes a 16-dimensional feature vector for a graph entity node: phi_V(v) in R^16.
    Contains no exploit-specific filenames or label-leaking shortcuts.
    Safely sanitizes invalid, missing, negative, or non-finite values.
    """
    data = graph.nodes[node_id]
    features = np.zeros(NODE_FEAT_DIM, dtype=np.float32)

    # [0:4] One-hot Entity Type (PROCESS, FILE, SOCKET, NAMESPACE)
    try:
        etype = int(data.get("entity_type", EntityType.PROCESS))
    except (TypeError, ValueError):
        etype = EntityType.PROCESS
    if 0 <= etype < 4:
        features[etype] = 1.0
    else:
        features[0] = 1.0

    # [4:7] User & Privilege Context
    try:
        uid = max(0, int(data.get("uid", 1000)))
    except (TypeError, ValueError):
        uid = 1000
    try:
        gid = max(0, int(data.get("gid", 1000)))
    except (TypeError, ValueError):
        gid = 1000
    features[4] = min(uid / 1000.0, 5.0)
    features[5] = min(gid / 1000.0, 5.0)
    features[6] = 1.0 if uid == 0 else 0.0

    # [7:10] Linux Effective Capability Indicators
    try:
        cap = int(data.get("cap_effective", 0))
    except (TypeError, ValueError):
        cap = 0
    features[7] = 1.0 if (cap & 0x0000000000200000) else 0.0   # CAP_SYS_ADMIN
    features[8] = 1.0 if (cap & 0x0000000000080000) else 0.0   # CAP_SYS_PTRACE
    features[9] = 1.0 if (cap & 0x0000000000001002) else 0.0   # CAP_NET_ADMIN | CAP_DAC_OVERRIDE

    # [10:12] Namespace Isolation Indicators
    is_host = bool(data.get("is_host_ns", False))
    try:
        mnt_ns = max(0, int(data.get("mnt_ns_id", 0)))
    except (TypeError, ValueError):
        mnt_ns = 0
    features[10] = 1.0 if is_host else 0.0
    features[11] = 1.0 if (not is_host and mnt_ns > 0) else 0.0

    # [12:14] Graph Topology Context
    features[12] = min(graph.in_degree(node_id) / 10.0, 1.0)
    features[13] = min(graph.out_degree(node_id) / 10.0, 1.0)

    # [14:16] Generic OS Boundary & Interactive Shell Indicators
    path_val = str(data.get("path", "") or "")
    comm_val = str(data.get("comm", "") or "")
    is_sensitive = any(s in path_val for s in SENSITIVE_PATHS)
    is_shell = (path_val in SHELL_BINARIES) or (comm_val in {"sh", "bash", "dash", "su", "sudo"})
    features[14] = 1.0 if is_sensitive else 0.0
    features[15] = 1.0 if is_shell else 0.0

    return np.nan_to_num(features, nan=0.0, posinf=1.0, neginf=0.0)


def extract_edge_features(edge_data: Dict[str, Any]) -> np.ndarray:
    """
    Computes a 10-dimensional feature vector for a causal edge: phi_E(e) in R^10.
    [0:8] One-hot EventType (UNKNOWN..MOUNT)
    [8]   log1p(bytes_transferred) / 16.0
    [9]   log1p(duration_ms) / 10.0
    """
    features = np.zeros(EDGE_FEAT_DIM, dtype=np.float32)
    try:
        etype = int(edge_data.get("event_type", EventType.UNKNOWN))
    except (TypeError, ValueError):
        etype = EventType.UNKNOWN
    if 0 <= etype < 8:
        features[etype] = 1.0
    else:
        features[0] = 1.0

    try:
        bytes_tx = max(0, int(edge_data.get("bytes", 0)))
    except (TypeError, ValueError):
        bytes_tx = 0
    try:
        dur_raw = float(edge_data.get("duration_ns", 0))
        if not math.isfinite(dur_raw) or dur_raw < 0:
            dur_raw = 0.0
        duration_ms = dur_raw / 1_000_000.0
    except (TypeError, ValueError):
        duration_ms = 0.0
    features[8] = min(math.log1p(bytes_tx) / 16.0, 1.0)
    features[9] = min(math.log1p(duration_ms) / 10.0, 1.0)
    return np.nan_to_num(features, nan=0.0, posinf=1.0, neginf=0.0)


def graph_to_tensors(
    subgraph: nx.MultiDiGraph,
    label: int = 0,
    scenario: str = "unknown",
) -> Dict[str, Any]:
    """Converts a NetworkX provenance subgraph into PyTorch tensor representations."""
    nodes = list(subgraph.nodes())
    node_to_idx = {node: i for i, node in enumerate(nodes)}

    if len(nodes) == 0:
        return {
            "x": torch.zeros((0, NODE_FEAT_DIM), dtype=torch.float32),
            "edge_index": torch.zeros((2, 0), dtype=torch.long),
            "edge_attr": torch.zeros((0, EDGE_FEAT_DIM), dtype=torch.float32),
            "y": torch.tensor([label], dtype=torch.float32),
            "num_nodes": 0,
            "scenario": scenario,
        }

    x = np.array([extract_node_features(subgraph, node) for node in nodes], dtype=np.float32)

    edges = []
    edge_attrs = []
    for u, v, edata in subgraph.edges(data=True):
        edges.append((node_to_idx[u], node_to_idx[v]))
        edge_attrs.append(extract_edge_features(edata))

    if len(edges) == 0:
        edges = [(i, i) for i in range(len(nodes))]
        edge_attrs = [np.zeros(EDGE_FEAT_DIM, dtype=np.float32) for _ in range(len(nodes))]

    edge_index = np.array(edges, dtype=np.int64).T
    edge_attr = np.array(edge_attrs, dtype=np.float32)

    return {
        "x": torch.from_numpy(x),
        "edge_index": torch.from_numpy(edge_index),
        "edge_attr": torch.from_numpy(edge_attr),
        "y": torch.tensor([label], dtype=torch.float32),
        "num_nodes": len(nodes),
        "scenario": scenario,
    }


def collate_graph_batch(
    graphs: List[Dict[str, Any]],
) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor]:
    """
    Collates a list of graph dictionaries into a single disjoint block batch:
    Returns (x_batch, edge_index_batch, edge_attr_batch, batch_indices, labels)
    """
    total_x = []
    total_edge_index = []
    total_edge_attr = []
    batch_indices = []
    labels = []
    node_offset = 0
    valid_graph_idx = 0

    for g in graphs:
        num_nodes = g["num_nodes"]
        if num_nodes == 0:
            continue

        x = g["x"]
        edge_index = g["edge_index"]
        edge_attr = g.get("edge_attr")
        if edge_attr is None:
            edge_attr = torch.zeros((edge_index.size(1), EDGE_FEAT_DIM), dtype=torch.float32)

        total_x.append(x)
        total_edge_index.append(edge_index + node_offset)
        total_edge_attr.append(edge_attr)
        batch_indices.append(torch.full((num_nodes,), valid_graph_idx, dtype=torch.long))
        labels.append(g["y"])

        node_offset += num_nodes
        valid_graph_idx += 1

    if len(total_x) == 0:
        return (
            torch.zeros((0, NODE_FEAT_DIM), dtype=torch.float32),
            torch.zeros((2, 0), dtype=torch.long),
            torch.zeros((0, EDGE_FEAT_DIM), dtype=torch.float32),
            torch.zeros((0,), dtype=torch.long),
            torch.zeros((0, 1), dtype=torch.float32),
        )

    return (
        torch.cat(total_x, dim=0),
        torch.cat(total_edge_index, dim=1),
        torch.cat(total_edge_attr, dim=0),
        torch.cat(batch_indices, dim=0),
        torch.cat(labels, dim=0).unsqueeze(1),
    )


def compute_graph_signature(g: Dict[str, Any]) -> str:
    """
    Computes an order-invariant canonical signature of a graph's node features,
    edge types, and label so identical graphs can be detected during dataset splitting.
    """
    x_rows = sorted(tuple(round(float(v), 3) for v in row) for row in g["x"].tolist())
    e_rows = sorted(
        tuple(round(float(v), 3) for v in row)
        for row in g.get("edge_attr", torch.zeros((0, EDGE_FEAT_DIM))).tolist()
    )
    payload = repr((x_rows, e_rows, int(g["y"].item()))).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def split_dataset_without_leakage(
    dataset: List[Dict[str, Any]],
    val_ratio: float = 0.2,
    seed: int = 42,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Groups graphs by canonical feature+topology signature BEFORE splitting into train
    and validation sets, guaranteeing zero identical-graph train/val contamination.
    """
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for g in dataset:
        groups[compute_graph_signature(g)].append(g)

    group_keys = list(groups.keys())
    rng = random.Random(seed)
    rng.shuffle(group_keys)

    val_target = max(1, int(len(dataset) * val_ratio))
    train_graphs: List[Dict[str, Any]] = []
    val_graphs: List[Dict[str, Any]] = []

    for key in group_keys:
        bucket = groups[key]
        if len(val_graphs) < val_target:
            val_graphs.extend(bucket)
        else:
            train_graphs.extend(bucket)

    # Ensure both splits contain both classes if possible
    if not any(g["y"].item() == 1 for g in val_graphs) or not any(g["y"].item() == 0 for g in val_graphs):
        # Stratified group split fallback
        pos_keys = [k for k in group_keys if groups[k][0]["y"].item() == 1]
        neg_keys = [k for k in group_keys if groups[k][0]["y"].item() == 0]
        train_graphs, val_graphs = [], []
        for k_list in (pos_keys, neg_keys):
            n_val = max(1, int(round(len(k_list) * val_ratio))) if len(k_list) > 1 else 0
            for idx, k in enumerate(k_list):
                if idx < n_val:
                    val_graphs.extend(groups[k])
                else:
                    train_graphs.extend(groups[k])

    return train_graphs, val_graphs


def generate_provenance_dataset(
    num_benign: int = 600,
    num_attacks: int = 400,
    seed: Optional[int] = 42,
) -> List[Dict[str, Any]]:
    """
    Generates a deterministic synthetic dataset of benign and exploit provenance subgraphs.
    """
    generator = TelemetryGenerator(seed=seed)
    dataset = []

    benign_specs = [
        ("nginx", generator.generate_nginx_workload),
        ("redis", generator.generate_redis_workload),
        ("cicd_build", generator.generate_cron_build_workload),
    ]
    for i in range(num_benign):
        sc_name, gen_fn = benign_specs[i % len(benign_specs)]
        dag = ProvenanceDAG()
        events = gen_fn()
        for e in events:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(events[-1].pid)
        if sg and len(sg) > 0:
            dataset.append(graph_to_tensors(sg, label=0, scenario=sc_name))

    attack_specs = [
        ("dirty_pipe", generator.generate_dirty_pipe_exploit),
        ("runc_breakout", generator.generate_runc_breakout_exploit),
        ("cap_sys_admin", generator.generate_cap_sys_admin_release_agent_exploit),
        ("docker_sock", generator.generate_docker_sock_exploit),
        ("ptrace_inject", generator.generate_ptrace_injection_exploit),
    ]
    for i in range(num_attacks):
        sc_name, gen_fn = attack_specs[i % len(attack_specs)]
        dag = ProvenanceDAG()
        events = gen_fn()
        for e in events:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(events[-1].pid)
        if sg and len(sg) > 0:
            dataset.append(graph_to_tensors(sg, label=1, scenario=sc_name))

    return dataset
