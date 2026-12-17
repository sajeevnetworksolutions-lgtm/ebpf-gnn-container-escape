"""
eBPF-GNN: Deterministic Provenance Graph Dataset Corpus & Benchmark Exporter
Generates a reproducible, leakage-free synthetic provenance dataset modeled on
DARPA TC entity-relationship ontology and MITRE ATT&CK for Containers.

NOTE: All samples in this corpus are deterministic synthetic captures generated
by TelemetryGenerator (telemetry_source="synthetic_simulator"), NOT live host captures.
"""

import json
import os
import sys
from typing import Any, Dict, List
import networkx as nx
import numpy as np
import torch

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from daemon.events import EventType
from daemon.provenance_dag import EntityType, ProvenanceDAG
from daemon.telemetry_generator import TelemetryGenerator
from gnn_engine.dataset import (
    compute_graph_signature,
    graph_to_tensors,
    split_dataset_without_leakage,
)

DATASET_METADATA = {
    "corpus_name": "eBPF-K8s-Provenance-Benchmark-v2.0",
    "telemetry_source": "synthetic_simulator",
    "is_real_world_capture": False,
    "disclosure": (
        "Synthetic provenance subgraphs generated via deterministic TelemetryGenerator "
        "simulations modeled after DARPA TC ontology and public NVD CVE PoC call sequences."
    ),
    "standards": [
        "DARPA TC (Transparent Computing) System Provenance Ontology",
        "MITRE ATT&CK for Containers (Techniques: T1611, T1068, T1610, T1055)",
        "NVD CVE Reference Vectors (CVE-2022-0847 Dirty Pipe, CVE-2024-21626 runc leak)",
    ],
    "entity_types": {
        "0": "PROCESS",
        "1": "FILE",
        "2": "SOCKET",
        "3": "NAMESPACE",
    },
    "threat_taxonomy": {
        "CVE-2022-0847_dirty_pipe": {"technique": "T1068", "name": "Dirty Pipe Privilege Escalation"},
        "CVE-2024-21626_runc_leak": {"technique": "T1611", "name": "runc CWD File Descriptor Escape"},
        "cap_sys_admin_cgroup": {"technique": "T1068", "name": "cgroup release_agent Host Breakout"},
        "docker_sock_abuse": {"technique": "T1610", "name": "Docker Daemon Socket Escape"},
        "ptrace_injection": {"technique": "T1055", "name": "Cross-Boundary Process Memory Injection"},
    },
}


def reconstruct_graph_from_json_record(record: Dict[str, Any]) -> nx.MultiDiGraph:
    """Rebuilds a NetworkX MultiDiGraph from a serialized provenance_corpus.json sample."""
    g = nx.MultiDiGraph()
    for n in record["nodes"]:
        g.add_node(
            n["id"],
            entity_type=n["entity_type"],
            uid=n["uid"],
            gid=n["gid"],
            cap_effective=n["cap_effective"],
            is_host_ns=n["is_host_ns"],
            mnt_ns_id=n["mnt_ns_id"],
            path=n.get("path", ""),
            comm=n.get("comm", ""),
        )
    for e in record["edges"]:
        g.add_edge(
            e["from"],
            e["to"],
            event_type=EventType(e["event_type"]),
            action=e["action"],
            bytes=e["bytes"],
            duration_ns=e["duration_ns"],
        )
    return g


def build_and_export_corpus(
    output_dir: str = "data",
    num_samples_per_vector: int = 50,
    seed: int = 42,
) -> Dict[str, Any]:
    """
    Deterministically builds, verifies, splits (without signature leakage), and exports
    the provenance dataset to JSON + PyTorch tensor formats.
    """
    os.makedirs(output_dir, exist_ok=True)
    generator = TelemetryGenerator(seed=seed)
    corpus_records: List[Dict[str, Any]] = []
    tensor_items: List[Dict[str, Any]] = []

    benign_generators = [
        ("nginx_high_concurrency", generator.generate_nginx_workload),
        ("redis_cache_throughput", generator.generate_redis_workload),
        ("cicd_compilation_build", generator.generate_cron_build_workload),
    ]

    for label_name, gen_fn in benign_generators:
        for i in range(num_samples_per_vector):
            dag = ProvenanceDAG()
            events = gen_fn()
            for e in events:
                dag.add_event(e)
            sg = dag.extract_causal_subgraph(events[-1].pid)
            if sg and len(sg.nodes()) > 0:
                tensors = graph_to_tensors(sg, label=0, scenario=label_name)
                sig = compute_graph_signature(tensors)
                tensors["signature"] = sig
                tensors["sample_id"] = f"benign_{label_name}_{i:03d}"
                tensor_items.append(tensors)

                corpus_records.append({
                    "id": tensors["sample_id"],
                    "scenario": label_name,
                    "label": 0,
                    "is_attack": False,
                    "telemetry_source": "synthetic_simulator",
                    "signature": sig,
                    "num_nodes": len(sg.nodes()),
                    "num_edges": len(sg.edges()),
                    "nodes": [
                        {
                            "id": str(n),
                            "entity_type": int(d.get("entity_type", 0)),
                            "label": str(d.get("comm") or d.get("path") or str(n)),
                            "comm": str(d.get("comm", "")),
                            "path": str(d.get("path", "")),
                            "uid": int(d.get("uid", 1000)),
                            "gid": int(d.get("gid", 1000)),
                            "cap_effective": int(d.get("cap_effective", 0)),
                            "mnt_ns_id": int(d.get("mnt_ns_id", 0)),
                            "is_host_ns": bool(d.get("is_host_ns", False)),
                        }
                        for n, d in sg.nodes(data=True)
                    ],
                    "edges": [
                        {
                            "from": str(u),
                            "to": str(v),
                            "event_type": int(d.get("event_type", 0)),
                            "action": str(d.get("action", "SYSCALL")),
                            "bytes": int(d.get("bytes", 0)),
                            "duration_ns": int(d.get("duration_ns", 0)),
                        }
                        for u, v, d in sg.edges(data=True)
                    ],
                })

    attack_generators = [
        ("CVE-2022-0847_dirty_pipe", generator.generate_dirty_pipe_exploit, "T1068"),
        ("CVE-2024-21626_runc_leak", generator.generate_runc_breakout_exploit, "T1611"),
        ("cap_sys_admin_cgroup", generator.generate_cap_sys_admin_release_agent_exploit, "T1068"),
        ("docker_sock_abuse", generator.generate_docker_sock_exploit, "T1610"),
        ("ptrace_injection", generator.generate_ptrace_injection_exploit, "T1055"),
    ]

    for label_name, gen_fn, mitre_id in attack_generators:
        for i in range(num_samples_per_vector):
            dag = ProvenanceDAG()
            events = gen_fn()
            for e in events:
                dag.add_event(e)
            sg = dag.extract_causal_subgraph(events[-1].pid)
            if sg and len(sg.nodes()) > 0:
                tensors = graph_to_tensors(sg, label=1, scenario=label_name)
                sig = compute_graph_signature(tensors)
                tensors["signature"] = sig
                tensors["sample_id"] = f"attack_{label_name}_{i:03d}"
                tensor_items.append(tensors)

                corpus_records.append({
                    "id": tensors["sample_id"],
                    "scenario": label_name,
                    "label": 1,
                    "is_attack": True,
                    "mitre_technique": mitre_id,
                    "telemetry_source": "synthetic_simulator",
                    "signature": sig,
                    "num_nodes": len(sg.nodes()),
                    "num_edges": len(sg.edges()),
                    "nodes": [
                        {
                            "id": str(n),
                            "entity_type": int(d.get("entity_type", 0)),
                            "label": str(d.get("comm") or d.get("path") or str(n)),
                            "comm": str(d.get("comm", "")),
                            "path": str(d.get("path", "")),
                            "uid": int(d.get("uid", 1000)),
                            "gid": int(d.get("gid", 1000)),
                            "cap_effective": int(d.get("cap_effective", 0)),
                            "mnt_ns_id": int(d.get("mnt_ns_id", 0)),
                            "is_host_ns": bool(d.get("is_host_ns", False)),
                        }
                        for n, d in sg.nodes(data=True)
                    ],
                    "edges": [
                        {
                            "from": str(u),
                            "to": str(v),
                            "event_type": int(d.get("event_type", 0)),
                            "action": str(d.get("action", "SYSCALL")),
                            "bytes": int(d.get("bytes", 0)),
                            "duration_ns": int(d.get("duration_ns", 0)),
                        }
                        for u, v, d in sg.edges(data=True)
                    ],
                })

    # Signature-grouped train/val/test assignment (zero signature leakage across splits)
    train_items, holdout_items = split_dataset_without_leakage(tensor_items, val_ratio=0.3, seed=seed)
    val_items, test_items = split_dataset_without_leakage(holdout_items, val_ratio=0.5, seed=seed + 1)

    split_map: Dict[str, str] = {}
    for g in train_items:
        split_map[g["sample_id"]] = "train"
    for g in val_items:
        split_map[g["sample_id"]] = "val"
    for g in test_items:
        split_map[g["sample_id"]] = "test"

    for rec, ten in zip(corpus_records, tensor_items):
        sp = split_map.get(rec["id"], "train")
        rec["split"] = sp
        ten["split"] = sp

    unique_sigs = len({r["signature"] for r in corpus_records})
    meta = dict(DATASET_METADATA)
    meta["seed"] = seed
    meta["unique_graph_signatures"] = unique_sigs
    meta["splits"] = {
        "train": sum(1 for r in corpus_records if r["split"] == "train"),
        "val": sum(1 for r in corpus_records if r["split"] == "val"),
        "test": sum(1 for r in corpus_records if r["split"] == "test"),
    }

    json_path = os.path.join(output_dir, "provenance_corpus.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "metadata": meta,
                "total_samples": len(corpus_records),
                "samples": corpus_records,
            },
            f,
            indent=2,
        )

    tensor_path = os.path.join(output_dir, "benchmark_dataset.pt")
    torch.save(tensor_items, tensor_path)

    benign_count = sum(1 for r in corpus_records if r["label"] == 0)
    attack_count = sum(1 for r in corpus_records if r["label"] == 1)
    avg_nodes = float(np.mean([r["num_nodes"] for r in corpus_records]))
    avg_edges = float(np.mean([r["num_edges"] for r in corpus_records]))

    return {
        "json_path": json_path,
        "tensor_path": tensor_path,
        "total_samples": len(corpus_records),
        "benign_samples": benign_count,
        "attack_samples": attack_count,
        "unique_signatures": unique_sigs,
        "splits": meta["splits"],
        "avg_nodes_per_graph": round(avg_nodes, 2),
        "avg_edges_per_graph": round(avg_edges, 2),
        "scenarios": sorted(set(r["scenario"] for r in corpus_records)),
        "seed": seed,
    }


if __name__ == "__main__":
    stats = build_and_export_corpus(seed=42)
    print("=" * 60)
    print("DETERMINISTIC DATASET CORPUS EXPORT COMPLETE (seed=42)")
    print(f"Total Graphs Exported : {stats['total_samples']}")
    print(f"  - Benign Subgraphs  : {stats['benign_samples']}")
    print(f"  - Exploit Subgraphs : {stats['attack_samples']}")
    print(f"Unique Graph Sigs     : {stats['unique_signatures']}")
    print(f"Splits                : {stats['splits']}")
    print(f"Avg Nodes / Edges     : {stats['avg_nodes_per_graph']} nodes, {stats['avg_edges_per_graph']} edges")
    print(f"Saved JSON            : {stats['json_path']}")
    print(f"Saved PyTorch Tensors : {stats['tensor_path']}")
    print("=" * 60)
