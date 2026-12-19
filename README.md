# eBPF-GNN: Zero-Day Container Escape & Privilege Escalation Detection in Kubernetes

[![License: Dual BSD/GPL](https://img.shields.io/badge/License-Dual%20BSD%2FGPL-blue.svg)](ebpf/probes.bpf.c)
[![Framework: PyTorch](https://img.shields.io/badge/ML-PyTorch%20%7C%20GraphSAGE-ee4c2c.svg)](https://pytorch.org/)
[![Kernel: eBPF / BPF CO-RE](https://img.shields.io/badge/Kernel-eBPF%20%2F%20libbpf-orange.svg)](https://ebpf.io/)
[![Security: Argon2id + RBAC](https://img.shields.io/badge/Security-Argon2id%20%7C%204--Role%20RBAC-0284c7.svg)](docs/SECURITY_AND_AUTHENTICATION.md)
[![Kubernetes: Native](https://img.shields.io/badge/K8s-DaemonSet%20Mitigation-326ce5.svg)](k8s/daemonset.yaml)

An enterprise-grade, provenance-driven detection and autonomous mitigation platform for Kubernetes clusters. `eBPF-GNN` pairs Linux eBPF CO-RE kernel probes (`libbpf` ring buffer) with a streaming **System Provenance Directed Acyclic Graph (DAG)**, an inductive **Edge-Conditioned & Bidirectional Causal GraphSAGE** engine, and a **Light Mode Enterprise SOC Console** protected by Argon2id authentication and strict 4-role RBAC.

> **Scientific Integrity & Environment Disclosure:**
> All telemetry benchmarks (`v1` 400-graph corpus and `v3` 1,440-graph privileged-overlap challenge corpus) use **deterministic synthetic simulations** (`telemetry_source="synthetic_simulator"`, `is_real_world_capture=False`), and Kubernetes enforcement executes cleanly in **`simulation_dry_run`** mode on non-cluster hosts. Live Linux kernel CO-RE verification and real Kubernetes cluster enforcement remain unverified in this Windows environment. Full scientific findings, baseline/ablation comparisons, and limitations are documented in [docs/RESEARCH_VALIDATION_AND_ABLATION.md](docs/RESEARCH_VALIDATION_AND_ABLATION.md).

---

## Enterprise SOC Dashboard Previews (Light Mode Only)

| Desktop SOC Console (`1440×900` · Dirty Pipe MITRE T1068 & Provenance DAG) | Mobile Responsive Drawer View (`390×844`) |
| :---: | :---: |
| ![Enterprise SOC Desktop View](docs/screenshots/enterprise_soc_desktop.png) | ![Enterprise SOC Mobile View](docs/screenshots/enterprise_soc_mobile.png) |

---

## System Architecture

```mermaid
flowchart LR
    A["Stage 1: K8s Pods<br/>(Container Workloads)"] -->|Syscalls| B["Stage 2: eBPF Probes<br/>(probes.bpf.c + RingBuf)"]
    B -->|Ordered SysEvents| C["Stage 3: Provenance DAG<br/>(G_t = V_t, E_t, phi_V, phi_E)"]
    C -->|Causal Subgraphs| D["Stage 4: GraphSAGE GNN<br/>(v1 Runtime + v3 Causal Bidirectional)"]
    D -->|Breakout Score| E["Stage 5: K8s Mitigation<br/>(MITRE Mapping & Dry-Run Policy)"]
    D -->|Protected REST API| F["Auth & RBAC Layer<br/>(Argon2id + HttpOnly Cookie + CSRF)"]
    F -->|Authenticated Views| G["Enterprise Light Mode SOC UI"]
```

1. **In-Kernel eBPF Telemetry (`ebpf/`):** CO-RE probes (`probes.bpf.c`, `probes.h`, `collector_shim.c`) capturing `sys_enter_setns`, `sys_enter_execve`, `kprobe/vfs_write`, `sys_enter_ptrace`, `sched_process_fork`, `sys_enter_socket`, and `sys_enter_mount` with capability bitmasks (`cap_effective`), cgroup IDs, namespace inodes, and per-CPU drop counters.
2. **Userspace Collector (`daemon/ebpf_collector.py`, `daemon/events.py`):** 224-byte `ctypes` ABI decoder, `EventReorderBuffer`, `/proc/<pid>/cgroup` container attribution, and clean kernel resource lifecycle.
3. **Provenance DAG (`daemon/provenance_dag.py`):** Streaming causal graph $G_t = (V_t, E_t, \phi_V, \phi_E)$ with duplicate-event deduplication, missing-parent tolerance, cycle prevention, bounded backward/forward BFS slicing, sliding-window pruning, and opt-in physical host-target namespace preservation (`preserve_host_target_ns=True` for v3).
4. **GraphSAGE Engines (`gnn_engine/`):**
   - **v1 Runtime Engine (`gnn_engine/model.py`, `gnn_engine/weights/ebpf_gnn_best.pt`):** Inductive 3-layer GraphSAGE ($\phi_V \in \mathbb{R}^{16}, \phi_E \in \mathbb{R}^{10}$) preserved for baseline pipeline compatibility.
   - **v3 Causal Bidirectional Extension (`gnn_engine/causal_model.py`, `gnn_engine/weights/ebpf_gnn_v3_causal.pt`):** 14-dim boundary-crossing edge features (`cross_ns_transition`, `iso_to_host_boundary`, `priv_escalation_edge`, `same_ns_edge`) + separate forward/reverse message passing validated against invariant rules, Random Forest, XGBoost, Graph-Level MLP, Strict Isomorphism pairs, and 6-fold LOAO ([RESEARCH_VALIDATION_AND_ABLATION.md](docs/RESEARCH_VALIDATION_AND_ABLATION.md)).
5. **Enterprise Authentication, Security Hardening & RBAC (`dashboard/auth.py`, `dashboard/server.py`):**
   - **Argon2id** password hashing, **SQLite server-side HMAC-hashed sessions**, `HttpOnly; SameSite=Strict` cookies (zero tokens in `localStorage`), constant-time `X-CSRF-Token` validation, per-IP login rate limiting, progressive brute-force account lockout, strict security headers, and 4-role backend RBAC (`super_admin`, `security_admin`, `security_analyst`, `viewer`). See [docs/SECURITY_AND_AUTHENTICATION.md](docs/SECURITY_AND_AUTHENTICATION.md).
6. **Enterprise Light Mode SOC UI (`dashboard/index.html`):** Sidebar-driven SaaS console with First-Run Admin Setup / Sign-In / One-Time Password Reset portal, Overview & Interactive Provenance DAG, Incident Investigation & Triage, Custom Telemetry Ingestion & K8s Dry-Run Containment, Health/Model/Audit Logs, and Super Admin User & Session Management.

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

## Research & Validation Summary

- **v1 Benchmark (`data/benchmark_report.json`, 800 synthetic trials):** `100%` recall / `0%` FAR at `1.044 ms` mean (`1.464 ms` P95) — Phase 1/2 independent research audit (`docs/RESEARCH_VALIDATION_AND_ABLATION.md`) demonstrated this reflected artificial separation in the initial 400-graph corpus (`node_exporter` 100% FP).
- **v3 Scientific Challenge Corpus (`1,440` graphs across 12 privileged/ambiguous/attack families, `0` signature overlap):**
  - Untouched v1 suffers `48.17%` benign FPR (`79/164`) on authorized `node_exporter`, `cadvisor`, CSI mounters, Docker CI, and same-NS debuggers; invariant rules suffer `34.76%–100%` FPR.
  - **Strict Causal Isomorphism (`base10` flags stripped, 3 seeds):** Pooled baselines (`RF`, `XGBoost`, `MLP`) collapse to `0.4790` ROC-AUC and independent-seed `random_topology` to `0.5055` ROC-AUC, while real causal message passing achieves `1.0000` ROC-AUC (`0%` FPR).
  - **6-Fold Leave-One-Attack-Out:** Bidirectional v3 GraphSAGE retains `100%` recall across all 6 unseen attack vectors, whereas `without_message_passing` misses `100%` of unseen `ptrace` (`0.2890` AUC), `64.2%` of `docker_sock`, and `50%` of `dirty_pipe`.

---

## Quick Start

```bash
pip install -r requirements.txt

# 1. Initialize your first Super Administrator securely (no hardcoded defaults)
python main.py init-admin --username secops_admin --email admin@soc.local
# (Or launch the dashboard directly to complete the one-time web setup at http://127.0.0.1:8080/)

# 2. Launch the Enterprise Light Mode SOC Dashboard (http://127.0.0.1:8080/)
python -u main.py dashboard --host 127.0.0.1 --port 8080

# 3. Run the complete 53-test unit, API, research-v3, stress & RBAC security suite
python -m pytest -v

# 4. Reproduce the v3 multi-seed ablation, strict isomorphism & LOAO experiments
python -u daemon/challenge_corpus.py
python -u gnn_engine/research_eval.py

# 5. Compile & run live kernel collector (Linux >=5.8 with BTF & root/CAP_BPF)
make -C ebpf
sudo python3 main.py collect
```

---

## Repository Structure

```
ebpf-gnn/
├── ebpf/                       # Linux Kernel CO-RE eBPF probes & libbpf C shim
├── daemon/
│   ├── ebpf_collector.py       # Userspace ctypes ringbuf collector
│   ├── events.py               # Kernel ABI struct definitions
│   ├── provenance_dag.py       # Causal DAG + opt-in v3 host-target semantics
│   ├── telemetry_generator.py  # v1 synthetic scenario simulator
│   ├── dataset_corpus.py       # v1 400-graph corpus builder
│   ├── challenge_corpus.py     # v3 1,440-graph privileged-overlap challenge corpus
│   └── k8s_mitigation.py       # MITRE mapping + K8s containment/dry-run engine
├── gnn_engine/
│   ├── model.py / dataset.py / train.py / inference.py   # Preserved v1 pipeline
│   ├── causal_model.py         # v3 14-dim causal edge features + Bidirectional GraphSAGE
│   ├── research_eval.py        # Multi-seed baselines, ablations, isomorphism & LOAO harness
│   └── weights/                # ebpf_gnn_best.pt (v1) & ebpf_gnn_v3_causal.pt (v3)
├── dashboard/
│   ├── auth.py                 # Argon2id, SQLite sessions, CSRF, lockout & 4-role RBAC
│   ├── server.py               # Enterprise SOC REST API & security middleware
│   └── index.html              # Strict Light Mode Enterprise SaaS SOC Console
├── k8s/                        # Kubernetes DaemonSet, RBAC & Quarantine NetworkPolicy
├── data/                       # v1 & v3 datasets + research_validation_results.json
├── docs/
│   ├── SECURITY_AND_AUTHENTICATION.md
│   ├── RESEARCH_VALIDATION_AND_ABLATION.md
│   ├── RESEARCH_BASELINE.md / VALIDATION_REPORT.md / FINAL_INDEPENDENT_AUDIT.md
│   └── screenshots/            # Verified desktop & mobile SOC captures
├── tests/                      # 53 automated tests (unit, E2E stress, v3 research, auth/RBAC)
├── main.py                     # CLI entry point (train, benchmark, demo, collect, dashboard, init-admin)
└── requirements.txt
```
