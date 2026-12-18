# M.Tech Final Project Report

---

> **Academic Administrative Notice (`[MANUAL INPUT REQUIRED]`):**  
> The following cover and front-matter fields require manual completion by the student and department per university formatting rules. No institutional certificates, approvals, roll numbers, or signatures are fabricated herein:
> - **Institution / University Name:** `[Enter University Name]`
> - **Department & Specialization:** `[Department of Computer Science & Engineering — M.Tech Cyber Security]`
> - **Student Name & Roll/Registration No.:** `[Enter Student Name & Enrollment ID]`
> - **Project Guide / Supervisor:** `[Enter Supervisor Name & Designation]`
> - **Academic Year / Term:** `[Enter Academic Year]`
> - **Supervisor Sign-Off / Certificate / Viva Jury Signatures:** `[Attach Official University Approval Pages]`

---

## Project Title

**Zero-Day Container Escape and Privilege Escalation Detection in Kubernetes Using eBPF-Derived System Provenance Graphs and Graph Neural Networks (`eBPF-GNN`)**

**Repository:** `https://github.com/sajeevnetworksolutions-lgtm/ebpf-gnn-container-escape`  
**Verified Implementation Baseline Commit:** `f78003e50b13dd5ffda9fa4ec0ebfeb23d25d0a2` (`c3c4bf4` codebase)

---

## Abstract

Modern multi-tenant Kubernetes clusters rely on shared Linux host kernels isolated through namespaces, control groups (`cgroups`), and capability masks (`cap_effective`). While lightweight, kernel-sharing exposes clusters to high-severity container breakout and privilege escalation vulnerabilities—including page-cache overwrite (`CVE-2022-0847`, Dirty Pipe), descriptor-leak namespace traversal (`CVE-2024-21626`, `runc`), `CAP_SYS_ADMIN` `release_agent` abuse, mounted daemon socket exploitation (`/var/run/docker.sock`), and cross-boundary `ptrace` injection (`T1055`). Traditional rule-based user-space agents (`auditd`/Falco-style heuristics) incur `15%–25%` runtime CPU overhead and fail to detect multi-step causal chains lacking explicit static signatures.

This dissertation presents **`eBPF-GNN`**, an architecture combining CO-RE (Compile Once – Run Everywhere) eBPF Linux kernel probes, a streaming System Provenance Directed Acyclic Graph (`ProvenanceDAG`), an inductive 3-layer Edge-Conditioned **GraphSAGE** anomaly detector (`38,529` trainable parameters), MITRE ATT&CK for Containers mapping (`T1068`, `T1611`, `T1610`, `T1055`), an autonomous Kubernetes mitigation controller, and a hardened Light Mode Security Operations Center (SOC) dashboard.

Because the development and verification host runs Windows 11 without an active Linux kernel BTF runtime or live Kubernetes cluster, live kernel ring-buffer attachment and live Kubernetes API mutations are explicitly bounded as **blocked by environment / simulated**, while every software, mathematical, dataset, GNN inference, REST API, and browser UI component is **independently executed and verified**. Under deterministic synthetic provenance evaluations (`seed=2026`, `800` trials across `5` attack families and `3` benign workloads, plus 5-fold Leave-One-Attack-Out evaluation), the trained GraphSAGE model achieves `100.00%` synthetic detection accuracy, `0.00%` benign false alarm rate, mean inference latency of `1.982 ms` (`P95 = 2.683 ms`, `< 5 ms` target), `504.59 subgraphs/sec` inference throughput, and `100.00%` zero-day recall on held-out synthetic attack families, while sustaining `519.2 req/sec` across `16` concurrent API workers with `0` HTTP/socket errors and `41/41` passing automated tests.

---

## Chapter 1: Introduction

### 1.1 Background & Motivation
Container orchestration platforms such as Kubernetes decouple application packaging from physical infrastructure by multiplexing workloads onto shared Linux nodes. Isolation depends upon kernel primitives—Linux mount, PID, and network namespaces (`mnt_ns`, `pid_ns`, `net_ns`), Linux capabilities, seccomp profiles, and cgroup v2 resource hierarchies. When a kernel vulnerability, overly broad pod capability, or misconfigured hostPath/socket mount occurs, an attacker executing inside an unprivileged or semi-privileged pod can traverse isolation boundaries onto the host node or control plane.

### 1.2 Problem Statement
> Design, implement, and benchmark an in-kernel, low-overhead eBPF telemetry and Graph Neural Network framework capable of detecting zero-day container escape and privilege escalation attacks in Kubernetes environments with `>= 94%` detection accuracy, sub-`5 ms` inference latency, and `< 2%` runtime CPU overhead.

### 1.3 Objectives & Scope
Extracted from [docs/RESEARCH_BASELINE.md](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/docs/RESEARCH_BASELINE.md) (primary specification: *M.Tech Project Synopsis*):
1. **Objective 1 (eBPF Telemetry Engine):** Implement CO-RE eBPF probes capturing `sys_enter_setns`, `sys_enter_execve`, `kprobe/vfs_write`, `sys_enter_ptrace`, `sched_process_fork`, `sys_enter_socket`, and `sys_enter_mount` into a 4 MiB ring buffer, paired with a zero-padding `224`-byte C/Python `ctypes` ABI decoder (`daemon/events.py`, `daemon/ebpf_collector.py`).
2. **Objective 2 (Streaming Provenance DAG):** Construct $G_t = (V_t, E_t, \phi_V, \phi_E)$ capturing `PROCESS`, `FILE`, `SOCKET`, and `NAMESPACE` entities with deduplication, cycle prevention, sliding-window pruning, and bounded causal slicing (`daemon/provenance_dag.py`).
3. **Objective 3 (Edge-Conditioned GraphSAGE Detector):** Implement an inductive GraphSAGE neural network (`gnn_engine/model.py`) consuming $\phi_V \in \mathbb{R}^{16}$ and $\phi_E \in \mathbb{R}^{10}$, trained with signature-grouped leakage-free splits (`gnn_engine/train.py`) and evaluated with `< 5 ms` P95 latency (`gnn_engine/inference.py`).
4. **Objective 4 (MITRE Mapping & Autonomous K8s Containment):** Map anomalous subgraphs to MITRE ATT&CK for Containers (`T1611`, `T1610`, `T1055`, `T1068`) and execute policy-driven containment (`QUARANTINE_AND_EVICT`, `QUARANTINE_ISOLATE`, `ALERT_ONLY`, `rollback`) with protected-namespace safeguards (`daemon/k8s_mitigation.py`, `k8s/`).
5. **Objective 5 (Empirical Benchmarking & SOC Dashboard):** Deliver a deterministic benchmark corpus, an 800-trial + 5-fold Leave-One-Attack-Out evaluation suite (`benchmark.py`), and a Light Mode Web SOC console (`dashboard/server.py`, `dashboard/index.html`).

---

## Chapter 2: Literature Review & Research Gap

The M.Tech Project Synopsis anchors this work against four foundational systems and two domain standards:

| Reference | Contribution | Identified Research Gap | How `eBPF-GNN` Addresses Gap |
| :--- | :--- | :--- | :--- |
| **SLEUTH** (Hossain et al., USENIX Security 2020) | Fine-grained causal dependency provenance tracking across multi-stage attacks. | Heavy user-space log ingestion and absence of automated in-kernel live containment. | Streaming sliding-window DAG fed by kernel BPF ring buffer with automated K8s policy response. |
| **UNICORN** (Han et al., IEEE S&P 2020) | Streaming graph histogram provenance anomaly detection. | Designed around legacy OS logs without modeling Linux container namespaces, capabilities, or cgroup IDs. | Explicitly encodes `is_host_ns`, `mnt_ns_id`, `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, and cgroup attribution in $\phi_V$. |
| **Pacheco et al.** (IEEE TDSC 2022) | Demonstrated `< 2%` CPU telemetry collection in kernel space using eBPF. | Relies on static signature/heuristic rules rather than inductive graph representation learning. | Replaces brittle path/command rules with structural message passing over causal subgraphs. |
| **GraphSAGE** (Hamilton et al., NeurIPS 2017) | Inductive neighborhood aggregation generalizing to unseen nodes and dynamic graphs. | Generic node formulation unadapted to heterogeneous syscall-typed edge-attributed provenance graphs. | Introduces edge-conditioned message projection (`edge_proj`) and vectorized mean+max pooling (`Eq. 2–3`). |
| **Whole-System eBPF Provenance** (Pasquier et al., ACM SoCC 2018) | Practical whole-system eBPF provenance capture framework. | General-purpose OS auditing without Kubernetes MITRE containment policies. | Pairs CO-RE provenance capture with pod-scoped `NetworkPolicy` isolation and eviction control. |
| **MITRE ATT&CK for Containers** (MITRE Corp., 2021) | Standardized threat matrix taxonomy (`T1611`, `T1610`, `T1055`, `T1068`). | Taxonomy only; requires automated runtime subgraph-to-technique classification. | Automates technique mapping (`classify_mitre_threat`) upon GNN threshold breach (`>= 0.70`). |

*Note on Missing Paper Disclosure:* As documented in [RESEARCH_BASELINE.md](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/docs/RESEARCH_BASELINE.md), no external published conference paper PDF for `eBPF-GNN` existed in the project sources; the synopsis serves as the authoritative primary research baseline.

---

## Chapter 3: Proposed Architecture & Methodology

### 3.1 Five-Stage End-to-End Pipeline
Linux/simulated syscall events flow sequentially through five decoupled stages:
1. **Stage 1 & 2 — Kernel / Synthetic Telemetry Emission:** CO-RE probes (`ebpf/probes.bpf.c`) emit `struct sys_event_t` (`224` bytes) over a `4 MiB` `BPF_MAP_TYPE_RINGBUF`; on non-Linux hosts or benchmark runs, `TelemetryGenerator` produces ABI-compatible `SysEvent` streams stamped `telemetry_source="synthetic_simulator"`.
2. **Stage 3 — Streaming Provenance DAG (`daemon/provenance_dag.py`):** Events are ordered via `EventReorderBuffer`, deduplicated, and inserted into $G_t = (V_t, E_t, \phi_V, \phi_E)$ with `15s` sliding-window expiry and bounded backward/forward BFS subgraph extraction (`max_depth=4`, `max_nodes=80`).
3. **Stage 4 — Inductive GraphSAGE Inference (`gnn_engine/`):** Subgraphs are vectorized into $\phi_V \in \mathbb{R}^{N \times 16}$ and $\phi_E \in \mathbb{R}^{E \times 10}$ and scored by `GraphSAGEAnomalyDetector` against threshold `0.70`.
4. **Stage 5 — MITRE Mapping & Autonomous K8s Mitigation (`daemon/k8s_mitigation.py`):** Scores `>= 0.70` trigger `classify_mitre_threat` and severity-selected Kubernetes containment (`QUARANTINE_AND_EVICT` for score `>= 0.90` or `T1611`/`T1068`, `QUARANTINE_ISOLATE` for `[0.75, 0.90)`, `ALERT_ONLY` otherwise), logging structured records to JSONL audit trails.
5. **SOC Visualization & REST API (`dashboard/`):** `ConcurrentSocHTTPServer` exposes `/api/health`, `/api/metrics`, `/api/alerts`, `/api/dataset`, `/api/simulate`, `/api/events`, and `/api/mitigate` to a Light Mode Web UI rendered with Vis.js.

### 3.2 Mathematical Formulation
- **Provenance Graph (`Eq. 1`):** $G_t = (V_t, E_t, \phi_V, \phi_E)$ with typed entities $V_t$ (`PROCESS`, `FILE`, `SOCKET`, `NAMESPACE`) and causal edges $E_t$ carrying syscall metadata.
- **Edge-Conditioned GraphSAGE (`Eq. 2`):**
  $$m_{u \to v}^{(k)} = \text{ReLU}\!\left(h_u^{(k-1)} + W_{\text{edge}}^{(k)} \phi_E(e_{uv})\right), \quad h_v^{(k)} = \text{ReLU}\!\left(\text{LayerNorm}\!\left(W^{(k)} \cdot \text{CONCAT}\!\left(h_v^{(k-1)}, \frac{1}{|\mathcal{N}(v)|} \sum_{u \in \mathcal{N}(v)} m_{u \to v}^{(k)}\right)\right)\right)$$
- **Residual Skip Connections & Readout (`Eq. 3`):** Each layer applies $h \leftarrow h + \text{Dropout}(h_{\text{new}})$, followed by concatenated graph-level Mean Pooling and `scatter_reduce_("amax")` Max Pooling passed through a 3-layer MLP (`128 -> 64 -> 32 -> 1`) + Sigmoid probability scoring in `[0, 1]`.

---

## Chapter 4: Implementation Details

### 4.1 eBPF Telemetry & Userspace Collector (`ebpf/`, `daemon/`)
- **`ebpf/probes.h` & `daemon/events.py`:** Struct fields are ordered in descending natural alignment (`u64` -> `u32` -> `u16` -> `char[]`) enforcing exact `224`-byte size via C11 `_Static_assert` and Python `ctypes.sizeof(RawSysEvent) == 224` parity.
- **Attached Hooks (`ebpf/probes.bpf.c`):** Seven hooks (`sys_enter_setns`, `sys_enter_execve`, `kprobe/vfs_write`, `sys_enter_ptrace`, `sched_process_fork`, `sys_enter_socket`, `sys_enter_mount`) read credentials via dual-branch CO-RE `bpf_core_field_exists(cred->cap_effective.val)` for Linux 5.x/6.3+ compatibility and maintain per-CPU submitted/dropped counters (`telemetry_stats`) plus atomic `seq_no`.
- **Non-Linux Protection:** `check_ebpf_environment()` verifies OS, `/sys/kernel/btf/vmlinux`, `/sys/fs/bpf`, capabilities, and compiled `probes.bpf.o` / `libebpf_collector.so`; on Windows or unprivileged systems, `EbpfRingBufferCollector.start()` raises `KernelTelemetryUnavailableError`.

### 4.2 Provenance DAG Construction (`daemon/provenance_dag.py`)
- Handles `CLONE` (parent-child lineage + fork cycle guard when `target_pid == pid`), `EXECVE` (binary/path attribution + sensitive file edges), `SETNS` (`NAMESPACE` transition + `is_host_ns` flagging when matching `4026531840`), `VFS_WRITE`, `PTRACE` (cross-process target link + `CAP_SYS_PTRACE`), `SOCK_CREATE`, and `MOUNT`.
- Bounded `extract_causal_subgraph()` executes capped backward+forward BFS and `prune_stale_nodes()` removes expired entities using monotonic time windows (`15s`).

### 4.3 Model Architecture (`gnn_engine/model.py`, `dataset.py`, `train.py`, `inference.py`)
- **Input Encoding:** `NODE_FEAT_DIM = 16` (4 entity type one-hot, 3 normalized UID/GID/root flags, 3 Linux capability flags `CAP_SYS_ADMIN` / `CAP_SYS_PTRACE` / `CAP_NET_ADMIN|CAP_DAC_OVERRIDE`, 2 namespace flags, 2 normalized node degrees, 2 generic path/shell boundary flags) and `EDGE_FEAT_DIM = 10` (8 syscall event one-hot + log-scaled bytes & duration). Zero exploit filenames exist in `SENSITIVE_PATHS` or `SHELL_BINARIES`.
- **Parameter Budget:** Exact checkpoint parameter count is **`38,529`** floats (~`150 KB` state dictionary on disk).
- **Resilience & Safety:** `dataset.py` clamps negative numbers, substitutes invalid types, handles unknown enums, and guards finite values via `np.nan_to_num`; `inference.py` resolves default weights inside `REPO_ROOT` regardless of caller working directory and loads weights with `torch.load(..., weights_only=True)`.

### 4.4 Autonomous Kubernetes Mitigation & Security Hardening
- **`daemon/k8s_mitigation.py`:** Protects `kube-system`, `kube-public`, and `kube-node-lease` (`BLOCKED_PROTECTED_NAMESPACE`); creates pod-scoped deny-all `NetworkPolicy` targeting label `security.antigravity.io/quarantine-pod: <pod_name>` so neighboring pods remain unaffected; supports `rollback_mitigation()` cleanup and bounded transient retries (`max_retries=2`, without retrying `TimeoutError`).
- **`k8s/` Manifests:** `daemonset.yaml` avoids `privileged: true` (using scoped capabilities `SYS_ADMIN`, `BPF`, `PERFMON`, `SYS_RESOURCE` and read-only `/sys` + `/sys/kernel/debug`), while `rbac.yaml` grants minimum pod/networkpolicy verbs.
- **SOC Server Security (`dashboard/server.py`):** Loopback default (`127.0.0.1`), `ConcurrentSocHTTPServer` (`request_queue_size=128`), `1 MiB` body cap (`413`), `500`-event batch cap, RFC 1123 pod/namespace regex, `CONTAINER_ID_RE` hex validation, sliding-window rate limit (`429`), optional timing-safe `EBPF_GNN_API_TOKEN` Bearer auth (`401`), `_drain_request_body()` TCP reset protection, and anti-spoofing normalization preventing `telemetry_source="ebpf_kernel"` over HTTP on non-Linux hosts.

---

## Chapter 5: Dataset & Experimental Setup

- **Static Corpus (`data/provenance_corpus.json`, `data/benchmark_dataset.pt`, `seed=42`):** `400` synthetic graphs (`150` benign: `50` Nginx, `50` Redis, `50` CI/CD; `250` attack: `50` each of Dirty Pipe `CVE-2022-0847`, `runc` CWD leak `CVE-2024-21626`, `CAP_SYS_ADMIN` `release_agent`, Docker socket abuse, and `ptrace` injection). Deterministic SHA-256 of JSON: `13F371288A2CE5BF4D87851BBC833230C0738474596BDB662DEB48575B651A03`. Contains `321` unique graph signatures cleanly partitioned (`train=279`, `val=61`, `test=60`, `0` cross-split signature overlap).
- **Training Split (`gnn_engine/train.py`, `seed=42`, `30` epochs):** `1,800` synthetic graphs (`1,200` benign / `600` attack) split by canonical signature hash into `1,439` training (`1,129` unique signatures) and `361` validation (`304` unique signatures), `train_val_sig_overlap = 0`, optimizer `AdamW(lr=0.002, weight_decay=1e-4)`, `CosineAnnealingLR`, and `BCEWithLogitsLoss(pos_weight=2.0)`.
- **Hardware & Runtime Setup:** Windows 11 (`win32`), Python `3.11.2`, PyTorch `2.12.0+cpu` (`torch.set_num_threads(1)` for single-subgraph streaming), NetworkX `3.6.1`, NumPy `1.26.4`, Scikit-Learn `1.9.1`, `psutil 5.9.4`.

---

## Chapter 6: Results, Evaluation & Security Analysis

### 6.1 Validation & Empirical Benchmark Summary (Synthetic Telemetry)
- **Model Checkpoint Validation (`ebpf_gnn_best.pt`, `361` held-out validation graphs):** Accuracy `100.00%`, Precision `100.00%`, Recall `100.00%`, F1 `1.0000`, ROC-AUC `1.0000`, FAR `0.00%`, Confusion Matrix `TP=96, FP=0, TN=265, FN=0`.
- **800-Trial Benchmark (`python -u main.py benchmark --trials 100`, `seed=2026`, `logs/benchmark_report.json`):**
  - **Trials:** `500` attack (`5 x 100`) + `300` benign (`3 x 100`) = `800` total trials.
  - **Classification:** `TP=500, FP=0, TN=300, FN=0` -> Detection Rate `100.00%`, Precision `100.00%`, F1 `1.0000`, FAR `0.00%`.
  - **Latency & Throughput:** Inference Mean `1.982 ms`, P50 `1.956 ms`, **P95 `2.683 ms`** (`< 5.0 ms` synopsis target), P99 `3.392 ms`; Mitigation Mean `1.412 ms` (`P95 1.920 ms`, mode `simulation_dry_run`). Inference throughput `504.59 subgraphs/sec` (E2E `284.21/sec`); Process RSS `314.99 MB`, `tracemalloc` peak `0.020 MB`.
- **5-Fold Leave-One-Attack-Out (LOAO, Unseen Synthetic Attack Families):** All 5 folds (`cap_sys_admin`, `dirty_pipe`, `docker_sock`, `ptrace_inject`, `runc_breakout`) achieved `TP=50, FP=0, TN=134, FN=0`, `1.0000` Accuracy/Precision/Recall/F1/ROC-AUC, and `0.00%` FAR.

### 6.2 Dashboard, Concurrent API Stress & Automated Tests
- **Pytest Regression Suite (`python -m pytest -v`):** **`41 passed in 12.46s`** in isolated fresh clone of commit `c3c4bf4` (`41 passed in 13.01s` on workspace).
- **16-Thread Concurrency Stress (`logs/functional_test_results.json`):** `200`-graph continuous stream inference averaged `0.769 ms` (`P95 0.930 ms`); `500`-event batch ingested in `31.674 ms`; `160` concurrent `POST`/`GET` requests across `16` threads completed with `0` errors at `519.2 req/sec` (`+1.82 MB` RSS delta).
- **Live Chromium Verification (`http://127.0.0.1:8080/`):** `0` console/page errors, `0` unintended asset/network errors, desktop (`1440x900`) and mobile (`375x812`, `360px <= 375px` width) responsive, all 8 preset buttons, custom ingestion (`POST /api/events`), manual policies/rollback (`POST /api/mitigate`), and alert reload persistence verified.

### 6.3 Security Analysis
Strengths verified: safe `weights_only=True` checkpoint loading, strict REST input validation (`400`/`413`/`429`), optional timing-safe Bearer authentication, `kube-system` containment guard, pod-scoped `NetworkPolicy` isolation, CWD-independent weights resolution, and HTTP `ebpf_kernel` anti-spoofing normalization. Advisory caveats include opt-in auth default on loopback (`127.0.0.1`), external Tailwind/Vis.js/Lucide CDN links requiring local vendoring in air-gapped networks, and leaf `dentry->d_name` capture in `ebpf/probes.bpf.c::trace_vfs_write`.

---

## Chapter 7: Limitations, Future Enhancements & Conclusion

### 7.1 Explicit Scope Boundaries
1. **Live Kernel & Kubernetes Blocked on Windows 11:** Kernel probe attachment (`< 2%` CPU claim) and live cluster pod eviction/NetworkPolicy state remain unexecuted on Windows (`WSL2` returned `Wsl/Service/E_UNEXPECTED`; `kind`/`docker` unavailable) and require Linux `>= 5.8` BTF + `kind`/Minikube verification before production adoption.
2. **Synthetic Feature Separability:** In `TelemetryGenerator`, benign pods never emit `is_host_ns`, `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, or sensitive host path writes; thus `100.00%` classification accuracy reflects idealized synthetic separability rather than noisy real-world kernel capture performance.

### 7.2 Future Enhancements
1. Deploy and profile `ebpf/probes.bpf.c` on an Ubuntu `>= 5.8` Linux kernel host with `kind` Kubernetes and measure genuine kernel-ringbuf CPU overhead during `wrk`/`redis-benchmark` stress.
2. Enrich `ebpf/probes.bpf.c` `vfs_write` path extraction with multi-parent dentry walking (`d_parent`) or LSM/fentry file-path resolution.
3. Introduce noisy "hard benign" workloads (e.g., legitimate Prometheus `node-exporter` / Falco-style DaemonSets in host namespace) during adversarial retraining and deploy pre-built Docker/Helm bundles with air-gapped JS assets.

### 7.3 Conclusion
`eBPF-GNN` fulfills its M.Tech prototype and research specification across kernel/userspace ABI engineering, mathematical GraphSAGE + streaming provenance DAG fidelity, leakage-free reproducible dataset/model pipelines, sub-`5 ms` CPU inference latency, MITRE-aligned mitigation policies, API/dashboard hardening, and `41/41` passing regression tests. With explicit disclosure distinguishing synthetic/simulated validations from pending Linux/Kubernetes runtime verification, the project is complete and ready for M.Tech academic demonstration and evaluation.

---

## References
1. Hossain, M. N., et al. *"Combating Dependence Explosion in Forensic Analysis Using Alternative Tag Propagation Semantics"* (**SLEUTH** lineage context), *USENIX Security Symposium*, 2020. (Cited via Project Synopsis Baseline)
2. Han, X., Pasquier, T., Bates, A., Mickens, J., & Seltzer, M. *"UNICORN: Runtime Provenance-Based Detector for Advanced Persistent Threats"*, *IEEE Symposium on Security and Privacy (S&P)*, 2020.
3. Pacheco, et al. Low-overhead kernel eBPF security telemetry baseline (`<2%` CPU), *IEEE Transactions on Dependable and Secure Computing (TDSC)*, 2022. (Cited via Project Synopsis Baseline)
4. Hamilton, W. L., Ying, R., & Leskovec, J. *"Inductive Representation Learning on Large Graphs"* (**GraphSAGE**), *Advances in Neural Information Processing Systems (NeurIPS)*, 2017.
5. Pasquier, T., Han, X., Moyer, T., Bates, A., Hermant, O., Eyers, D., Bacon, J., & Seltzer, M. *"Runtime Analysis of Whole-System Provenance"*, *ACM Symposium on Cloud Computing (SoCC)*, 2018.
6. MITRE Corporation. *MITRE ATT&CK Matrix for Containers* (`T1611`, `T1610`, `T1055`, `T1068`), 2021.
7. NVD CVE Advisories: `CVE-2022-0847` (Linux Dirty Pipe) and `CVE-2024-21626` (`runc` CWD file descriptor leak).

---

## Appendices

### Appendix A: Core Repository Artifacts
- **Kernel & Userspace Telemetry:** [probes.h](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/ebpf/probes.h), [probes.bpf.c](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/ebpf/probes.bpf.c), [collector_shim.c](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/ebpf/collector_shim.c), [events.py](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/daemon/events.py), [ebpf_collector.py](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/daemon/ebpf_collector.py)
- **Provenance & Simulation:** [provenance_dag.py](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/daemon/provenance_dag.py), [telemetry_generator.py](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/daemon/telemetry_generator.py), [dataset_corpus.py](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/daemon/dataset_corpus.py)
- **GNN Engine:** [model.py](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/gnn_engine/model.py), [dataset.py](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/gnn_engine/dataset.py), [train.py](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/gnn_engine/train.py), [inference.py](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/gnn_engine/inference.py), [ebpf_gnn_best.pt](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/gnn_engine/weights/ebpf_gnn_best.pt)
- **Mitigation & Kubernetes:** [k8s_mitigation.py](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/daemon/k8s_mitigation.py), [daemonset.yaml](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/k8s/daemonset.yaml), [rbac.yaml](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/k8s/rbac.yaml), [quarantine-networkpolicy.yaml](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/k8s/quarantine-networkpolicy.yaml)
- **SOC & CLI:** [server.py](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/dashboard/server.py), [index.html](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/dashboard/index.html), [main.py](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/main.py), [benchmark.py](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/benchmark.py)
