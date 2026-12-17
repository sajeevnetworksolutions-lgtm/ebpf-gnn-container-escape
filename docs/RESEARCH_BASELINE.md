# Research Baseline & Traceability Matrix

## 1. Primary Source & Baseline Scope

- **Primary Baseline Document Located:** `MTech_CyberSecurity_Project2_Synopsis (1).pdf` — *"M.Tech Project Synopsis & Dissertation Proposal: Zero-Day Container Escape and Privilege Escalation Detection in Kubernetes Using eBPF-Derived System Provenance Graphs and Graph Neural Networks"* (4 pages, Department of Computer Science & Engineering, Specialization in Cyber Security & Cloud Systems).
- **Missing Source Disclosure:** No separate full published IEEE/conference paper file for `eBPF-GNN` was found in the workspace or repository. Consequently, the M.Tech Project Synopsis (alongside the 6 foundational IEEE/USENIX/ACM references cited in Section 11 of the synopsis) serves as the primary scientific and engineering specification.

### Cited Literature Baseline (Synopsis Sections 3 & 11)
1. **SLEUTH** (Hossain et al., USENIX Security 2020): Causal dependency tracking across multi-stage intrusions; gap: heavy user-space log parsing/storage overhead and no in-kernel live prevention.
2. **UNICORN** (Han et al., IEEE S&P 2020): Streaming graph histogram provenance anomaly detection; gap: evaluated on legacy OS logs without container namespace/cgroup boundary modeling.
3. **Pacheco et al.** (IEEE TDSC 2022): Ultra-low-overhead (`<2%` CPU) eBPF telemetry in Linux kernel space; gap: relies on static rule heuristics rather than graph-representation learning.
4. **GraphSAGE** (Hamilton et al., NeurIPS 2017): Inductive representation learning over dynamic/unseen graph nodes; gap: generic formulation not specialized for streaming edge-labelled provenance DAGs.
5. **MITRE ATT&CK for Containers** (MITRE Corp., 2021): Threat matrix taxonomy (`T1611`, `T1610`, `T1055`, `T1068`).
6. **Whole-System eBPF Provenance** (Pasquier et al., ACM SoCC 2018): Practical Linux provenance capture using eBPF.

---

## 2. Extracted Research Specification

### 2.1 Formal Problem Statement & Objectives (Synopsis Section 5)
> Design, implement, and benchmark an in-kernel, low-overhead eBPF telemetry and Graph Neural Network framework capable of detecting zero-day container escape and privilege escalation attacks in Kubernetes environments with `>=94%` detection accuracy, sub-5ms latency, and `<2%` CPU overhead.

- **Objective 1 (In-Kernel eBPF Telemetry Engine):** Develop sandboxed eBPF C probes hooking `sys_enter_setns`, `sys_enter_execve`, `vfs_write`, `sys_enter_ptrace`, and `sock_create` (plus `clone`/`mount` lifecycle events) streaming causal events via a lockless BPF ring buffer with `<2%` CPU overhead.
- **Objective 2 (Dynamic Provenance DAG Constructor):** Construct a streaming Directed Acyclic Graph $G_t = (V_t, E_t, \phi_V, \phi_E)$ representing causal interactions across processes, files, network sockets, and Linux namespaces.
- **Objective 3 (Graph Neural Network Anomaly Detector):** Formulate an inductive GraphSAGE model incorporating node and edge features to classify anomalous subgraphs representing privilege escalation and namespace breakout paths.
- **Objective 4 (MITRE ATT&CK Container Mapping & Mitigation):** Map detected anomaly subgraphs to MITRE ATT&CK for Containers (`T1611`, `T1610`, `T1055`, `T1068`) and trigger automated pod quarantine/eviction via Kubernetes API.
- **Objective 5 (Empirical Benchmarking):** Validate against CVE-2022-0847 (Dirty Pipe), CVE-2024-21626 (runc cwd leak), `CAP_SYS_ADMIN` cgroup abuse, `/var/run/docker.sock` abuse, and `ptrace` injection under heavy benign workloads (Nginx, Redis, CI/CD builds).

### 2.2 Mathematical Formulation (Synopsis Section 7)
1. **Eq. 1 — Provenance Graph Representation:**
   $$G_t = (V_t, E_t, \phi_V, \phi_E)$$
   - $V_t$: Active system entities (`PROCESS`, `FILE`, `SOCKET`, `NAMESPACE`).
   - $E_t \subseteq V_t \times V_t$: Directed causal edges (syscalls).
   - $\phi_V: V \to \mathbb{R}^d$: Node feature mapping (UID, GID, capability bitmask, namespace ID, degree, entity type).
   - $\phi_E: E \to \mathbb{R}^c$: Edge feature mapping (syscall type, duration/temporal delta, bytes transferred).
2. **Eq. 2 — Inductive Neighborhood Message Passing (GraphSAGE):**
   $$h_v^{(k)} = \sigma\Big[ W^{(k)} \cdot \text{CONCAT}\big( h_v^{(k-1)}, \text{AGGREGATE}_k(\{h_u^{(k-1)}, \forall u \in \mathcal{N}(v)\}) \big) \Big]$$
3. **Eq. 3 — Subgraph Breakout Anomaly Score:**
   $$\text{Score}(G_{\text{sub}}) = \text{Sigmoid}\big(\text{MLP}[\text{READOUT}(\{h_v^{(K)}, \forall v \in V(G_{\text{sub}})\})]\big) \in [0, 1]$$

### 2.3 Synopsis Comparative Targets (Synopsis Section 9)
| Metric | Traditional (`auditd`/Falco) | Synopsis Target (`eBPF-GNN`) |
|---|---|---|
| Runtime CPU Overhead | 15% – 25% | `< 2.0%` |
| Dirty Pipe Detection (CVE-2022-0847) | 18.5% | `>= 95.2%` |
| runc Breakout Detection (CVE-2024-21626) | 24.0% | `>= 94.8%` |
| Detection Time-to-Compromise (TTC) | 120 ms – 450 ms | `< 5 ms` |
| False Alarm Rate (FAR) under Stress | 8.4% | `< 0.8%` |

---

## 3. Research-to-Implementation Traceability Matrix

| Research Requirement | Architecture Component | Exact File & Symbols | Reproducible Validation / Test |
|---|---|---|---|
| **Obj. 1:** eBPF syscall tracepoints (`setns`, `execve`, `vfs_write`, `ptrace`, `socket`, `clone`, `mount`) | In-Kernel eBPF C Probes & ABI Header | [`ebpf/probes.h`](../ebpf/probes.h) (`struct sys_event_t`), [`ebpf/probes.bpf.c`](../ebpf/probes.bpf.c), [`ebpf/Makefile`](../ebpf/Makefile) | Static & ABI layout tests (`tests/test_ebpf_collector.py`); live ringbuf decode via `daemon/ebpf_collector.py` (Linux kernel mode) |
| **Obj. 1b:** Userspace RingBuf collector, lost-event tracking, container/cgroup enrichment | Userspace eBPF Collector | [`daemon/events.py`](../daemon/events.py) (`RawSysEvent`, `SysEvent`), [`daemon/ebpf_collector.py`](../daemon/ebpf_collector.py) (`EbpfRingBufferCollector`, `CollectorStats`) | `tests/test_ebpf_collector.py` (binary ABI roundtrip, NUL-string truncation, ringbuf ordering, lost-event accounting, lifecycle cleanup) |
| **Obj. 2 / Eq. 1:** Streaming Provenance DAG $G_t=(V_t,E_t,\phi_V,\phi_E)$ & slicing | Provenance DAG Engine | [`daemon/provenance_dag.py`](../daemon/provenance_dag.py) (`ProvenanceDAG`, `add_event`, `extract_causal_subgraph`, `prune_stale_nodes`) | `tests/test_provenance_dag.py` (ancestry, backward/forward causal slicing, deduplication, missing parents, 200+ disjoint graphs, pruning) |
| **Obj. 3 / Eq. 2–3:** Inductive GraphSAGE with edge-conditioned message passing & readout | GNN Engine | [`gnn_engine/model.py`](../gnn_engine/model.py) (`EdgeConditionedSAGEConv`, `GraphSAGEAnomalyDetector`), [`gnn_engine/dataset.py`](../gnn_engine/dataset.py) (`extract_node_features`, `extract_edge_features`, `graph_to_tensors`, `collate_graph_batch`) | `tests/test_gnn_engine.py` (tensor shapes, edge features, permutation/batch invariance, zero-shortcut audit, Leave-One-Attack-Out zero-day eval) |
| **Obj. 3b:** Reproducible training, weighted loss, checkpointing, sub-5ms inference | Training & Inference | [`gnn_engine/train.py`](../gnn_engine/train.py) (`train_model`, `evaluate`), [`gnn_engine/inference.py`](../gnn_engine/inference.py) (`BreakoutInferenceEngine`) | `python main.py train --epochs 30` & `tests/test_gnn_engine.py` |
| **Obj. 4:** MITRE ATT&CK mapping (`T1611`, `T1610`, `T1055`, `T1068`) & K8s containment | Mitigation Controller | [`daemon/k8s_mitigation.py`](../daemon/k8s_mitigation.py) (`K8sMitigationController`, `classify_mitre_threat`, `execute_mitigation`, `rollback_mitigation`) | `tests/test_k8s_mitigation.py` (policy selection, NetworkPolicy + pod eviction, failure/timeout handling, rollback, JSONL audit log) |
| **Obj. 5:** Empirical benchmarking (5 attack vectors, 3 benign workloads, latency, memory, throughput) | Benchmark Suite & Dataset Corpus | [`benchmark.py`](../benchmark.py), [`daemon/telemetry_generator.py`](../daemon/telemetry_generator.py), [`daemon/dataset_corpus.py`](../daemon/dataset_corpus.py), `data/provenance_corpus.json`, `data/benchmark_dataset.pt` | `python main.py benchmark --trials 100` & `tests/test_dataset_corpus.py` |
| **End-to-End SOC Visualization:** REST API, alert pipeline, mitigation trigger, Vis.js DAG | Web SOC Server & UI | [`dashboard/server.py`](../dashboard/server.py), [`dashboard/index.html`](../dashboard/index.html) | `tests/test_dashboard_api.py` (live HTTP integration tests against `/api/health`, `/api/simulate`, `/api/alerts`, `/api/mitigate`, `/api/metrics`, `/api/dataset`) |
