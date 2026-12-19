# eBPF-GNN: Zero-Day Container Escape & Privilege Escalation Detection in Kubernetes

[![License: Dual BSD/GPL](https://img.shields.io/badge/License-Dual%20BSD%2FGPL-blue.svg)](ebpf/probes.bpf.c)
[![Framework: PyTorch](https://img.shields.io/badge/ML-PyTorch%20%7C%20GraphSAGE-ee4c2c.svg)](https://pytorch.org/)
[![Kernel: eBPF / BPF CO-RE](https://img.shields.io/badge/Kernel-eBPF%20%2F%20libbpf-orange.svg)](https://ebpf.io/)
[![Kubernetes: Native](https://img.shields.io/badge/K8s-DaemonSet%20Mitigation-326ce5.svg)](k8s/daemonset.yaml)

An in-kernel, provenance-driven detection and autonomous mitigation framework for Kubernetes clusters. `eBPF-GNN` pairs Linux eBPF CO-RE kernel probes (`libbpf` ring buffer) with a streaming **System Provenance Directed Acyclic Graph (DAG)** and an inductive **Edge-Conditioned GraphSAGE** model to detect container escape and privilege escalation subgraphs in **sub-5 ms** latency and trigger **MITRE ATT&CK**-mapped Kubernetes containment.

> **Baseline & Validation Disclosure:** Primary specification is [docs/RESEARCH_BASELINE.md](docs/RESEARCH_BASELINE.md) (derived from the M.Tech Project Synopsis). Full empirical metrics, dataset accounting, and Windows/simulation boundaries are documented in [docs/VALIDATION_REPORT.md](docs/VALIDATION_REPORT.md), [docs/FINAL_INDEPENDENT_AUDIT.md](docs/FINAL_INDEPENDENT_AUDIT.md), [docs/COMPLETE_SYSTEM_TEST_REPORT.md](docs/COMPLETE_SYSTEM_TEST_REPORT.md), and [docs/DASHBOARD_REDESIGN_REPORT.md](docs/DASHBOARD_REDESIGN_REPORT.md).

---

## System Architecture

```mermaid
flowchart LR
    A["Stage 1: K8s Pods<br/>(Container Workloads)"] -->|Syscalls| B["Stage 2: eBPF Probes<br/>(probes.bpf.c + RingBuf)"]
    B -->|Ordered SysEvents| C["Stage 3: Provenance DAG<br/>(G_t = V_t, E_t, phi_V, phi_E)"]
    C -->|Causal Subgraphs| D["Stage 4: GraphSAGE GNN<br/>(Edge-Conditioned Scoring)"]
    D -->|Score >= 0.70| E["Stage 5: K8s Mitigation<br/>(MITRE Mapping & Containment)"]
    D -->|REST API| F["Light Mode SOC Dashboard"]
```

1. **In-Kernel eBPF Telemetry (`ebpf/`):** CO-RE probes (`probes.bpf.c`, `probes.h`, `collector_shim.c`) capturing `sys_enter_setns`, `sys_enter_execve`, `kprobe/vfs_write`, `sys_enter_ptrace`, `sched_process_fork`, `sys_enter_socket`, and `sys_enter_mount` with capability bitmasks (`cap_effective`), cgroup IDs, namespace inodes, and per-CPU drop counters.
2. **Userspace Collector (`daemon/ebpf_collector.py`, `daemon/events.py`):** Zero-padding 224-byte `ctypes` ABI decoder, `EventReorderBuffer`, `/proc/<pid>/cgroup` container attribution, and clean kernel resource lifecycle.
3. **Provenance DAG (`daemon/provenance_dag.py`):** Streaming causal graph $G_t = (V_t, E_t, \phi_V, \phi_E)$ with duplicate-event deduplication, missing-parent tolerance, cycle prevention, bounded backward/forward BFS slicing, and sliding-window pruning.
4. **Edge-Conditioned GraphSAGE (`gnn_engine/`):** Inductive 3-layer GraphSAGE consuming node features ($\phi_V \in \mathbb{R}^{16}$) and edge features ($\phi_E \in \mathbb{R}^{10}$) with vectorized `scatter_reduce_` readout pooling. Trained with `BCEWithLogitsLoss` on signature-grouped leakage-free splits.
5. **Autonomous K8s Containment (`daemon/k8s_mitigation.py`, `k8s/`):** Maps threats to MITRE ATT&CK for Containers (`T1611`, `T1610`, `T1055`, `T1068`), selects policy (`QUARANTINE_AND_EVICT`, `QUARANTINE_ISOLATE`, `ALERT_ONLY`), creates deny-all `NetworkPolicy`, evicts pods, supports rollback, and persists JSONL audit logs.
6. **REST API & Light Mode SOC Dashboard (`dashboard/`):** Thread-safe server (`ConcurrentSocHTTPServer`) exposing `/api/health`, `/api/metrics`, `/api/alerts`, `/api/dataset`, `/api/simulate`, `/api/events`, and `/api/mitigate` with an interactive Light Mode Only SOC console featuring custom `eBPF-GNN` branding/logo, interactive Provenance DAG with Node Inspector & edge timestamps, 8 scenario controls, custom event ingest, policy triggers & rollback, alert filtering, and System Health diagnostics.

---

## Targeted Threat Vectors & MITRE Mapping

| Threat Vector | CVE / Mechanism | Primary Hook | MITRE ATT&CK ID |
| :--- | :--- | :--- | :--- |
| **Dirty Pipe** | `CVE-2022-0847` (Page cache splice) | `kprobe/vfs_write`, `execve` | **T1068** (Privilege Escalation) |
| **runc Breakout** | `CVE-2024-21626` (`/proc/self/fd` leak) | `sys_enter_setns`, `execve` | **T1611** (Escape to Host) |
| **Release Agent Abuse** | `CAP_SYS_ADMIN` cgroup breakout | `mount`, `vfs_write`, `execve` | **T1068** (Privilege Escalation) |
| **Docker Socket Abuse** | `/var/run/docker.sock` / `containerd.sock` | `vfs_write`, `execve` | **T1610** (Deploy Container) |
| **Process Injection** | Cross-boundary memory hijacking | `sys_enter_ptrace` | **T1055** (Process Injection) |

---

## Verified Benchmark Summary (800 Trials + 5-Fold LOAO)

Measured on synthetic provenance telemetry (`seed=2026`, `simulation_dry_run` mitigation):
- **Confusion Matrix:** `TP = 500`, `FP = 0`, `TN = 300`, `FN = 0`
- **Detection Rate (Recall):** `100.00%` | **Precision:** `100.00%` | **F1:** `1.0000` | **FAR:** `0.00%`
- **Inference Latency:** Mean `1.044 ms` | P50 `0.998 ms` | **P95 `1.464 ms`** (`< 5 ms` target) | P99 `1.737 ms`
- **Leave-One-Attack-Out (LOAO) Zero-Day Recall:** `100.00%` across all 5 held-out attack families (`0.00%` benign FAR).

---

## Quick Start

```bash
pip install -r requirements.txt

# 1. Generate deterministic dataset corpus (400 graphs, seed=42)
python daemon/dataset_corpus.py

# 2. Train GraphSAGE model (leakage-free signature split)
python main.py train --epochs 30 --seed 42

# 3. Run full test suite (41 unit, integration, API & stress tests)
python -m pytest -v

# 4. Run 800-trial empirical benchmark + LOAO zero-day evaluation
python main.py benchmark --trials 100

# 5. Launch Light Mode Web SOC Dashboard (http://127.0.0.1:8080/)
python -u main.py dashboard --host 127.0.0.1 --port 8080

# 6. Compile & run live kernel collector (Linux >=5.8 with BTF & root/CAP_BPF)
make -C ebpf
sudo python3 main.py collect
```

---

## Repository Structure

```
ebpf-gnn/
├── ebpf/                       # Linux Kernel CO-RE eBPF probes & libbpf C shim
│   ├── probes.bpf.c
│   ├── probes.h
│   ├── collector_shim.c
│   └── Makefile
├── daemon/                     # Collector, Provenance DAG, Simulator, Mitigation
│   ├── ebpf_collector.py
│   ├── events.py
│   ├── provenance_dag.py
│   ├── telemetry_generator.py
│   ├── dataset_corpus.py
│   └── k8s_mitigation.py
├── gnn_engine/                 # Edge-Conditioned GraphSAGE Engine
│   ├── model.py
│   ├── dataset.py
│   ├── train.py
│   ├── inference.py
│   └── weights/ebpf_gnn_best.pt
├── dashboard/                  # Light Mode Enterprise SOC UI & Threading REST API
│   ├── index.html
│   └── server.py
├── k8s/                        # Kubernetes DaemonSet, RBAC & Quarantine NetworkPolicy
│   ├── daemonset.yaml
│   ├── rbac.yaml
│   └── quarantine-networkpolicy.yaml
├── data/                       # Deterministic Corpus (JSON + PyTorch Tensors)
│   ├── provenance_corpus.json
│   └── benchmark_dataset.pt
├── docs/                       # Research Baseline, Validation & Audit Reports
│   ├── RESEARCH_BASELINE.md
│   ├── VALIDATION_REPORT.md
│   ├── FINAL_INDEPENDENT_AUDIT.md
│   ├── COMPLETE_SYSTEM_TEST_REPORT.md
│   ├── DASHBOARD_FUNCTIONAL_VERIFICATION.md
│   └── DASHBOARD_REDESIGN_REPORT.md
├── submission/                 # Final M.Tech Academic Delivery Package
│   ├── MTECH_FINAL_PROJECT_REPORT.md
│   ├── ARCHITECTURE_DIAGRAMS.md
│   ├── DATASET_AND_MODEL_DOCUMENTATION.md
│   ├── DEMONSTRATION_SCRIPT.md
│   ├── PRESENTATION_OUTLINE.md
│   ├── VIVA_QUESTIONS_AND_ANSWERS.md
│   ├── INSTALLATION_AND_EXECUTION_GUIDE.md
│   ├── TESTING_AND_VERIFICATION_SUMMARY.md
│   ├── LIMITATIONS_AND_FUTURE_WORK.md
│   └── FINAL_SUBMISSION_CHECKLIST.md
├── tests/                      # Complete Pytest/Unittest Suite (41 tests)
├── benchmark.py
├── main.py
└── requirements.txt
```
