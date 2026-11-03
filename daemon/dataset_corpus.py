"""
eBPF-GNN: Provenance Graph Dataset Corpus & Benchmark Exporter
Standardized provenance dataset based on DARPA TC schema and MITRE ATT&CK for Containers.
Exports ground-truth labeled graph datasets for reproducible research and benchmark auditing.
"""

import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import json
import torch
import numpy as np
from typing import Dict, List, Any
from daemon.provenance_dag import ProvenanceDAG, EntityType
from daemon.telemetry_generator import TelemetryGenerator
from gnn_engine.dataset import graph_to_tensors, SENSITIVE_PATHS

# Dataset Provenance Metadata
DATASET_METADATA = {
    "corpus_name": "eBPF-K8s-Provenance-Benchmark-v1.0",
    "standards": [
        "DARPA TC (Transparent Computing) System Provenance Ontology",
        "MITRE ATT&CK for Containers (Techniques: T1611, T1068, T1610, T1055)",
        "NVD CVE Database (CVE-2022-0847 Dirty Pipe, CVE-2024-21626 runc leak)"
    ],
    "entity_types": {
        "0": "PROCESS",
        "1": "FILE",
        "2": "SOCKET",
        "3": "NAMESPACE"
    },
    "threat_taxonomy": {
        "CVE-2022-0847": {"technique": "T1068", "name": "Dirty Pipe Privilege Escalation"},
        "CVE-2024-21626": {"technique": "T1611", "name": "runc CWD File Descriptor Escape"},
        "CAP_SYS_ADMIN": {"technique": "T1068", "name": "cgroup release_agent Host Breakout"},
        "DOCKER_SOCK": {"technique": "T1610", "name": "Docker Daemon Socket Escape"},
        "PTRACE_INJECT": {"technique": "T1055", "name": "Cross-Boundary Process Memory Injection"}
    }
}


def build_and_export_corpus(output_dir: str = "data", num_samples_per_vector: int = 50) -> Dict[str, Any]:
    """
    Builds a structured benchmark dataset, saves serialized JSON & PyTorch tensors,
    and returns comprehensive dataset analytics.
    """
    os.makedirs(output_dir, exist_ok=True)
    generator = TelemetryGenerator()
    corpus_records = []
    pyg_tensors = []

    # 1. Benign Workload Scenarios (Class 0)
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
            if sg:
                tensors = graph_to_tensors(sg, label=0)
                pyg_tensors.append(tensors)
                corpus_records.append({
                    "id": f"benign_{label_name}_{i:03d}",
                    "scenario": label_name,
                    "label": 0,
                    "is_attack": False,
                    "num_nodes": len(sg.nodes()),
                    "num_edges": len(sg.edges()),
                    "nodes": [{"id": str(n), "type": d.get("entity_type", 0), "label": d.get("comm") or d.get("path") or str(n)} for n, d in sg.nodes(data=True)],
                    "edges": [{"from": str(u), "to": str(v), "action": d.get("action", "SYSCALL")} for u, v, d in sg.edges(data=True)]
                })

    # 2. Malicious Container Escape Vectors (Class 1)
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
            if sg:
                tensors = graph_to_tensors(sg, label=1)
                pyg_tensors.append(tensors)
                corpus_records.append({
                    "id": f"attack_{label_name}_{i:03d}",
                    "scenario": label_name,
                    "label": 1,
                    "is_attack": True,
                    "mitre_technique": mitre_id,
                    "num_nodes": len(sg.nodes()),
                    "num_edges": len(sg.edges()),
                    "nodes": [{"id": str(n), "type": d.get("entity_type", 0), "label": d.get("comm") or d.get("path") or str(n)} for n, d in sg.nodes(data=True)],
                    "edges": [{"from": str(u), "to": str(v), "action": d.get("action", "SYSCALL")} for u, v, d in sg.edges(data=True)]
                })

    # Save JSON Corpus
    json_path = os.path.join(output_dir, "provenance_corpus.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({
            "metadata": DATASET_METADATA,
            "total_samples": len(corpus_records),
            "samples": corpus_records
        }, f, indent=2)

    # Save Tensor Dataset for Model Evaluation
    tensor_path = os.path.join(output_dir, "benchmark_dataset.pt")
    torch.save(pyg_tensors, tensor_path)

    benign_count = sum(1 for r in corpus_records if r["label"] == 0)
    attack_count = sum(1 for r in corpus_records if r["label"] == 1)
    avg_nodes = float(np.mean([r["num_nodes"] for r in corpus_records]))
    avg_edges = float(np.mean([r["num_edges"] for r in corpus_records]))

    summary = {
        "json_path": json_path,
        "tensor_path": tensor_path,
        "total_samples": len(corpus_records),
        "benign_samples": benign_count,
        "attack_samples": attack_count,
        "avg_nodes_per_graph": round(avg_nodes, 2),
        "avg_edges_per_graph": round(avg_edges, 2),
        "scenarios": list(set(r["scenario"] for r in corpus_records))
    }

    return summary


if __name__ == "__main__":
    stats = build_and_export_corpus()
    print("=" * 60)
    print("DATASET CORPUS EXPORT COMPLETE")
    print(f"Total Graphs Exported : {stats['total_samples']}")
    print(f"  - Benign Subgraphs  : {stats['benign_samples']}")
    print(f"  - Exploit Subgraphs : {stats['attack_samples']}")
    print(f"Avg Nodes / Edges     : {stats['avg_nodes_per_graph']} nodes, {stats['avg_edges_per_graph']} edges")
    print(f"Saved JSON            : {stats['json_path']}")
    print(f"Saved PyTorch Tensors : {stats['tensor_path']}")
    print("=" * 60)
