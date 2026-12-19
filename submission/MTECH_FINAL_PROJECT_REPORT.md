# M.Tech Final Project Report

---

> **Institutional Cover & Administrative Metadata (`[MANUAL STUDENT / UNIVERSITY INPUT REQUIRED]`):**  
> Per academic integrity rules, no university approvals, signatures, roll numbers, or publication claims have been fabricated. Populate these fields per your department's `.docx`/`.pdf` thesis template prior to submission:
> - **Institution / University Name:** `[Enter University Name]`
> - **Department & Specialization:** `[Department of Computer Science & Engineering — M.Tech Cyber Security]`
> - **Student Name & Registration / Roll No.:** `[Enter Student Name & Registration ID]`
> - **Project Guide / Supervisor Name:** `[Enter Supervisor Name & Designation]`
> - **Academic Year / Semester:** `[Enter Academic Year]`
> - **University Certificate, Anti-Plagiarism & Viva Approval Pages:** `[Attach Official Signed Forms]`

---

## Project Title

**Zero-Day Container Escape and Privilege Escalation Detection in Kubernetes Using eBPF-Derived System Provenance Graphs and Graph Neural Networks (`eBPF-GNN`)**

**Repository:** `https://github.com/sajeevnetworksolutions-lgtm/ebpf-gnn-container-escape`  
**Verified Submission Baseline Commit:** `2d77bdace65a593015d150ac8c1257e7c24d0c0a` (`main`)

---

## Abstract

Multi-tenant Kubernetes clusters rely on a shared Linux host kernel segmented via namespaces, control groups (`cgroups`), and effective capability bitmasks (`cap_effective`). Container escape and privilege escalation exploits—including page-cache overwrite (`CVE-2022-0847`, Dirty Pipe), leaked file descriptor traversal (`CVE-2024-21626`, `runc`), `CAP_SYS_ADMIN` `release_agent` abuse, mounted daemon socket abuse (`/var/run/docker.sock`), and cross-boundary `ptrace` injection (`T1055`)—violate container boundaries within milliseconds. Traditional rule-based user-space intrusion detection agents (`auditd`/Falco heuristics) introduce `15%–25%` runtime CPU overhead and struggle to correlate multi-stage causal attack lineages.

This report documents the end-to-end engineering, research alignment, and verification of **`eBPF-GNN`**, an intrusion detection and autonomous response prototype combining CO-RE (Compile Once – Run Everywhere) eBPF Linux kernel probes, a streaming System Provenance Directed Acyclic Graph (`ProvenanceDAG`), an inductive 3-layer Edge-Conditioned **GraphSAGE** anomaly detector (`38,529` trainable parameters), MITRE ATT&CK for Containers threat mapping (`T1068`, `T1611`, `T1610`, `T1055`), a policy-driven Kubernetes mitigation controller, and an enterprise Light-Mode-Only Security Operations Center (SOC) dashboard (`#f8fafc` canvas) with custom `eBPF-GNN` shield branding.

Because the development workstation executes on Windows 11 without an active Linux kernel BTF runtime (`WSL2` unavailable) or live Kubernetes cluster, live kernel ring-buffer attachment and live Kubernetes API mutations are explicitly classified as **blocked by environment / simulation dry-run**. Meanwhile, all software pipelines, mathematical formulation, deterministic datasets, PyTorch inference, REST endpoints, 16-thread stress stability, and Light Mode Chromium dashboard workflows have been directly executed and verified. Across `800` deterministic synthetic evaluation trials (`seed=2026`) and 5-fold Leave-One-Attack-Out (LOAO) cross-family generalization experiments, the trained GraphSAGE model records `100.00%` synthetic classification accuracy, `0.00%` synthetic benign false alarm rate, single-threaded CPU inference latency of `1.982 ms` mean (`P95 = 2.683 ms`, `< 5.0 ms` target), `504.59 subgraphs/sec` throughput, `519.2 req/sec` concurrent API throughput with `0` errors across `16` threads, and **`41/41` passing automated tests**.

---

## Chapter 1: Introduction, Problem Statement & Objectives

### 1.1 Introduction
Kubernetes pods achieve density and rapid startup by sharing a single Linux kernel across co-located workloads rather than virtualizing hardware per tenant. Security isolation relies upon mount/PID/network namespaces, Linux capabilities, cgroups, and seccomp filters. When misconfigurations (`CAP_SYS_ADMIN`, host socket mounts) or kernel bugs (`CVE-2022-0847`, `CVE-2024-21626`) occur, adversaries break out onto the underlying host node.

### 1.2 Problem Statement
> Design, implement, and benchmark an in-kernel, low-overhead eBPF telemetry and Graph Neural Network framework capable of detecting zero-day container escape and privilege escalation attacks in Kubernetes environments with `>= 94%` detection accuracy, sub-`5 ms` inference latency, and `< 2%` runtime CPU overhead.

### 1.3 Objectives & Scope
Grounded in [RESEARCH_BASELINE.md](../docs/RESEARCH_BASELINE.md) (primary specification: *M.Tech Project Synopsis*):
1. **eBPF Telemetry Architecture:** Design CO-RE probes (`ebpf/probes.bpf.c`) and a zero-padding `224`-byte C/Python `ctypes` ABI (`ebpf/probes.h`, `daemon/events.py`, `daemon/ebpf_collector.py`).
2. **Streaming Provenance DAG:** Construct dynamic causal graph $G_t = (V_t, E_t, \phi_V, \phi_E)$ with deduplication, cycle prevention, bounded slicing, and `15s` sliding-window pruning (`daemon/provenance_dag.py`).
3. **GraphSAGE Anomaly Model:** Implement an inductive Edge-Conditioned GraphSAGE detector (`gnn_engine/model.py`) over node features ($\phi_V \in \mathbb{R}^{16}$) and edge features ($\phi_E \in \mathbb{R}^{10}$) with signature-grouped leakage-free training (`gnn_engine/train.py`).
4. **MITRE ATT&CK Mapping & Mitigation:** Classify anomalous graphs to `T1068`, `T1611`, `T1610`, `T1055`, execute policy-selected containment (`QUARANTINE_ISOLATE`, `QUARANTINE_AND_EVICT`, `ALERT_ONLY`, `ROLLBACK`), and persist JSONL audit trails (`daemon/k8s_mitigation.py`, `k8s/`).
5. **Enterprise SOC Dashboard & Evaluation:** Provide a hardened Light-Mode-Only SOC web console (`dashboard/server.py`, `dashboard/index.html`) alongside an 800-trial statistical benchmark and 5-fold LOAO suite (`benchmark.py`).

---

## Chapter 2: Literature Review & Research Gap

The primary M.Tech synopsis identifies four seminal systems and two industry standards:

| Reference | Core Contribution | Research Gap Addressed by `eBPF-GNN` |
| :--- | :--- | :--- |
| **SLEUTH** (Hossain et al., USENIX Security 2020) | Causal tag propagation & forensic provenance tracking. | Heavy user-space log ingestion and absence of automated Kubernetes containment. |
| **UNICORN** (Han et al., IEEE S&P 2020) | Streaming graph histogram provenance anomaly detection. | Built for legacy host logs without container namespaces, cgroups, or capability masks. |
| **Pacheco et al.** (IEEE TDSC 2022) | Proved `< 2%` CPU telemetry overhead using Linux eBPF probes. | Relies on static heuristics rather than inductive graph representation learning. |
| **GraphSAGE** (Hamilton et al., NeurIPS 2017) | Inductive neighborhood aggregation across unseen graph nodes. | Generic formulation lacking edge-conditioned syscall weights (`phi_E`). |
| **Whole-System eBPF Provenance** (Pasquier et al., ACM SoCC 2018) | Whole-system Linux provenance auditing via eBPF. | Lacks container-escape MITRE mapping and pod quarantine orchestration. |
| **MITRE ATT&CK for Containers** (MITRE Corp., 2021) | Standardized threat matrix (`T1611`, `T1610`, `T1055`, `T1068`). | Taxonomy reference requiring runtime causal subgraph classification. |

*Source Transparency Note:* As recorded in [RESEARCH_BASELINE.md](../docs/RESEARCH_BASELINE.md), no external published conference paper PDF for `eBPF-GNN` was provided in the project workspace; therefore, the M.Tech Project Synopsis constitutes the primary research baseline.

---

## Chapter 3: Proposed Architecture & System Methodology

### 3.1 Five-Stage System Pipeline
```mermaid
flowchart LR
    A["Stage 1: Pod Workloads<br/>(Linux / Synthetic Simulator)"] -->|Syscalls| B["Stage 2: eBPF Probes + RingBuf<br/>(224B ABI + EventReorderBuffer)"]
    B -->|Ordered SysEvents| C["Stage 3: Provenance DAG<br/>(15s Window + Dedup + BFS Slice)"]
    C -->|Causal Subgraph| D["Stage 4: Edge-Conditioned GraphSAGE<br/>(38,529 Params · Threshold 0.70)"]
    D -->|Breakout Score| E["Stage 5: MITRE + K8s Mitigation<br/>(Dry-Run / Mock API + Audit Log)"]
    D -->|JSON REST API| F["Light Mode Enterprise SOC Dashboard<br/>(http://127.0.0.1:8080/)"]
```

### 3.2 Mathematical Methodology
- **Eq. 1 — Dynamic Provenance Graph:** $G_t = (V_t, E_t, \phi_V, \phi_E)$ over entities `PROCESS`, `FILE`, `SOCKET`, and `NAMESPACE`.
- **Eq. 2 — Edge-Conditioned GraphSAGE Message Passing:**
  $$m_{u \to v}^{(k)} = \text{ReLU}\!\left(h_u^{(k-1)} + W_{\text{edge}}^{(k)} \phi_E(e_{uv})\right), \quad h_v^{(k)} = \text{ReLU}\!\left(\text{LayerNorm}\!\left(W^{(k)} \cdot \text{CONCAT}\!\left(h_v^{(k-1)}, \frac{1}{|\mathcal{N}(v)|} \sum_{u \in \mathcal{N}(v)} m_{u \to v}^{(k)}\right)\right)\right)$$
- **Eq. 3 — Subgraph Breakout Score:** Vectorized Mean pooling and `scatter_reduce_("amax")` Max pooling concatenate into `[B, 128]`, feeding a 3-layer MLP (`128 -> 64 -> 32 -> 1`) and Sigmoid output in `[0, 1]`.

---

## Chapter 4: Core Implementation (eBPF, Provenance DAG & GraphSAGE)

### 4.1 eBPF Architecture (`ebpf/`)
- **Probes ([probes.bpf.c](../ebpf/probes.bpf.c)):** Instruments seven tracepoints/kprobes (`sys_enter_setns`, `sys_enter_execve`, `kprobe/vfs_write`, `sys_enter_ptrace`, `sched_process_fork`, `sys_enter_socket`, `sys_enter_mount`) streaming events into a `4 MiB` `BPF_MAP_TYPE_RINGBUF`. Dual-branch CO-RE checking (`bpf_core_field_exists(cred->cap_effective.val)`) maintains Linux `5.x` and `6.3+` compatibility; per-CPU arrays (`telemetry_stats`) count ringbuf submissions/drops and `seq_counter` emits monotonic hints.
- **Zero-Padding Binary ABI ([probes.h](../ebpf/probes.h), [events.py](../daemon/events.py)):** Fields ordered descending (`u64 -> u32 -> u16 -> char[]`) guarantee exact `224`-byte `struct sys_event_t` and `ctypes.sizeof(RawSysEvent) == 224` parity. Non-Linux hosts fail safely via `KernelTelemetryUnavailableError` ([ebpf_collector.py](../daemon/ebpf_collector.py)).

### 4.2 Streaming Provenance DAG ([provenance_dag.py](../daemon/provenance_dag.py))
- Deduplicates exact event tuples (cache capped at `50,000`), synthesizes missing parent placeholders (`missing_parents`), prevents cyclic `CLONE` process chains, performs bounded BFS causal slicing (`max_depth=4`, `max_nodes=80`), and prunes stale entities beyond the `15s` sliding window.

### 4.3 GraphSAGE Model ([model.py](../gnn_engine/model.py), [dataset.py](../gnn_engine/dataset.py), [inference.py](../gnn_engine/inference.py))
- **Node Features ($\phi_V \in \mathbb{R}^{16}$):** Entity type one-hot `[0:4]`, UID/GID/root flag `[4:7]`, Linux capabilities (`CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_NET_ADMIN|CAP_DAC_OVERRIDE`) `[7:10]`, host/isolated namespace `[10:12]`, normalized degrees `[12:14]`, and generic boundary/shell flags `[14:16]`. No exploit filenames exist in feature extraction.
- **Edge Features ($\phi_E \in \mathbb{R}^{10}$):** Syscall one-hot `[0:8]`, `log1p(bytes)/16.0`, and `log1p(duration_ms)/10.0`.
- **Model Scale & Safety:** **`38,529`** parameters stored in [ebpf_gnn_best.pt](../gnn_engine/weights/ebpf_gnn_best.pt), loaded via `torch.load(..., weights_only=True)`, with `resolve_checkpoint_path()` resolving inside `REPO_ROOT` regardless of caller working directory.

---

## Chapter 5: Dataset Generation, Training & Evaluation

- **Static Benchmark Corpus ([dataset_corpus.py](../daemon/dataset_corpus.py)):** `400` deterministic synthetic graphs (`seed=42`, SHA-256 `13F371288A2CE5BF4D87851BBC833230C0738474596BDB662DEB48575B651A03`, `telemetry_source="synthetic_simulator"`, `is_real_world_capture=False`), containing `150` benign (`Nginx`, `Redis`, `CI/CD`) and `250` attack graphs (`50x5`), `321` unique signatures partitioned leakage-free (`train=279`, `val=61`, `test=60`, `0` cross-split signature overlap). JSON and PyTorch `.pt` tensors match bit-for-bit.
- **Training Pipeline ([train.py](../gnn_engine/train.py)):** `1,800` synthetic graphs (`1,200` benign / `600` attack) split by `compute_graph_signature()` into `1,439` train (`1,129` sigs) / `361` val (`304` sigs), **`train_val_sig_overlap = 0`**, trained for `30` epochs (`batch_size=32`, `AdamW(lr=0.002, weight_decay=1e-4)`, `CosineAnnealingLR`, `BCEWithLogitsLoss(pos_weight=2.0)`). Saved weights achieve `100.00%` validation F1 (`TP=96, FP=0, TN=265, FN=0`).

---

## Chapter 6: Light Mode SOC Dashboard & API Implementation

Redesigned in pure **Light Mode Only** with custom `eBPF-GNN` branding ([dashboard/index.html](../dashboard/index.html), [dashboard/server.py](../dashboard/server.py)):
- **Visual Interface:** Bright enterprise Light Mode palette (`#f8fafc` canvas, `#ffffff` cards, `#f1f5f9` elevated surfaces, zero dark mode), custom vector shield+provenance-graph logo ([ebpf_gnn_logo.svg](../docs/assets/ebpf_gnn_logo.svg)) and inline SVG favicon, 6 runtime KPI cards, honest `SIMULATOR (Windows)` & `K8s: simulation_dry_run` badges, and clean separation of runtime counts from offline checkpoint F1 (`100.0% · Offline Static`).
- **Interactive Provenance DAG:** Clean heading (`System Provenance DAG`), auto-stabilized centered Vis.js `<canvas>` (`network.fit()`), interactive SVG fallback, `+`/`-`/`Fit`/`Clear` toolbar, Empty/Loading/Error overlays, **Selected Node Inspector** (`PID`, `PPID`, `UID`, `capabilities`, `mnt_ns_id`), and **Causal Edge & Event Relationships** UTC timeline.
- **Threat Monitoring & Operations:** Visual distinction for **`SECURE`**, **`SUSPICIOUS`**, **`ESCAPED`**, and **`MITIGATED`**; alert filtering by MITRE technique/search string; 8 categorized scenario triggers with in-flight duplicate lock; full Custom Event Ingestion form (`POST /api/events`); 4 dry-run policy actions (`QUARANTINE_ISOLATE`, `QUARANTINE_AND_EVICT`, `ALERT_ONLY`, `ROLLBACK`); and System Health diagnostics with offline `API: UNREACHABLE` detection.

---

## Chapter 7: Experimental Results & Verification Summary

### 7.1 Benchmark & Leave-One-Attack-Out Results *(Synthetic Telemetry)*
From [benchmark_report.json](../logs/benchmark_report.json) (`python -u main.py benchmark --trials 100`, `seed=2026`):
- **800-Trial Classification (`500` attack + `300` benign):** `TP=500, FP=0, TN=300, FN=0` (`100.00%` Recall, `100.00%` Precision, `1.0000` F1, `0.00%` FAR).
- **Latency & Footprint:** Mean `1.982 ms`, P50 `1.956 ms`, **P95 `2.683 ms`** (`< 5.0 ms` target), P99 `3.392 ms`; Inference Throughput `504.59 subgraphs/sec`; dry-run mitigation mean `1.412 ms` (`P95 1.920 ms`); RSS `314.99 MB`, `tracemalloc` peak `0.020 MB`.
- **5-Fold LOAO Generalization:** All 5 held-out synthetic attack families (`cap_sys_admin`, `dirty_pipe`, `docker_sock`, `ptrace_inject`, `runc_breakout`) achieved `TP=50, FP=0, TN=134, FN=0` (`1.0000` F1, `0.00%` FAR).

### 7.2 Automated Tests, Concurrency Stress & Browser QA
- **Pytest Suite (`python -m pytest -v`):** **`41 passed`** (`0` failed, `0` skipped across 9 test modules).
- **16-Thread API Stress ([functional_test_results.json](../logs/functional_test_results.json)):** `200`-subgraph stream (`0.769 ms` mean / `0.930 ms` P95), `500`-event batch (`31.674 ms`), `160` concurrent HTTP requests across `16` threads with `0` errors (`519.2 req/sec`, `+1.82 MB` RSS delta).
- **Real Chromium Browser QA ([DASHBOARD_REDESIGN_REPORT.md](../docs/DASHBOARD_REDESIGN_REPORT.md)):** `0` console errors, `0` unintended HTTP errors, all 8 preset buttons, benign<->attack transitions, DAG zoom/fit/clear, alert filters, custom `POST /api/events` (valid/attack/`BAD_POD!`), all 4 `POST /api/mitigate` policies, reload persistence, Tablet (`768x1024`, `0` overflow), and Mobile (`375x812`, `0` overflow).

| Redesigned Light Mode SOC — Desktop (`1440x900`) | Redesigned Light Mode SOC — Mobile (`375x812`) |
| :---: | :---: |
| ![Desktop Light SOC](../docs/assets/soc_dashboard_desktop.png) | ![Mobile Light SOC](../docs/assets/soc_dashboard_mobile.png) |

---

## Chapter 8: Security Analysis

- **Inference & Supply-Chain Safety:** `weights_only=True` checkpoint loading prevents pickle RCE; `resolve_checkpoint_path()` anchors weights inside `REPO_ROOT`.
- **API & DoS Protection:** Loopback `127.0.0.1` default, `1 MiB` body cap (`413`), `500`-event batch cap (`400`), strict RFC 1123 pod/namespace & hex `container_id` regexes, mandatory `pod_name`, sliding-window rate limiting (`429`), optional timing-safe `EBPF_GNN_API_TOKEN` Bearer auth (`401`), `_drain_request_body()` TCP reset guard, and anti-spoofing normalization blocking `telemetry_source="ebpf_kernel"` on non-Linux hosts.
- **Kubernetes Containment Safety:** Pod-scoped `NetworkPolicy` labels protect co-tenant pods from blast radius; `PROTECTED_NAMESPACES` blocks destructive operations in `kube-system`/`kube-public`/`kube-node-lease`; `daemonset.yaml` enforces `privileged: false` with read-only `/sys` and `/sys/kernel/debug`.

---

## Chapter 9: Limitations & Future Scope

1. **Blocked Live Kernel & Kubernetes Verification:** Windows 11 cannot compile/attach `probes.bpf.c` or execute real `kind`/Minikube pods; production/hardware claims require Linux `>= 5.8` BTF + live cluster verification.
2. **Synthetic Data Separability:** Synthetic attacks cleanly isolate features (`is_host_ns`, `CAP_SYS_ADMIN`, sensitive boundary paths) absent in the 3 synthetic benign workloads; noisy production DaemonSets will lower raw separation until real kernel captures are included in training.
3. **Kernel Path Truncation & CDN Assets:** `trace_vfs_write` records leaf `dentry->d_name` (future upgrade: `bpf_d_path`), and Vis.js CDN should be locally vendored for air-gapped environments (SVG fallback already operates offline).

---

## Chapter 10: Conclusion

`eBPF-GNN` meets its M.Tech research objectives as an independently tested, leakage-free, reproducible container security prototype featuring CO-RE eBPF ABI engineering, bounded causal DAG slicing, `38,529`-parameter Edge-Conditioned GraphSAGE scoring (`P95 = 2.683 ms`), MITRE-aligned mitigation controls, hardened APIs (`519.2 req/sec` under 16-thread load), `41/41` passing automated tests, and a browser-verified Light Mode SOC dashboard. Explicitly scoped around Windows simulation/dry-run boundaries, the repository is ready for final academic submission and live defense demonstration.

---

## References
1. Hossain, M. N., et al. *"Combating Dependence Explosion in Forensic Analysis Using Alternative Tag Propagation Semantics"* (**SLEUTH**), *USENIX Security Symposium*, 2020. (Baseline Synopsis Citation)
2. Han, X., Pasquier, T., Bates, A., Mickens, J., & Seltzer, M. *"UNICORN: Runtime Provenance-Based Detector for Advanced Persistent Threats"*, *IEEE Symposium on Security and Privacy (S&P)*, 2020.
3. Pacheco, et al. Ultra-low-overhead eBPF kernel security telemetry (`<2%` CPU), *IEEE TDSC*, 2022. (Baseline Synopsis Citation)
4. Hamilton, W. L., Ying, R., & Leskovec, J. *"Inductive Representation Learning on Large Graphs"* (**GraphSAGE**), *NeurIPS*, 2017.
5. Pasquier, T., Han, X., Moyer, T., Bates, A., Hermant, O., Eyers, D., Bacon, J., & Seltzer, M. *"Runtime Analysis of Whole-System Provenance"*, *ACM SoCC*, 2018.
6. MITRE Corporation. *MITRE ATT&CK Matrix for Containers* (`T1611`, `T1610`, `T1055`, `T1068`), 2021.
7. NVD CVE Advisories: `CVE-2022-0847` (Linux Dirty Pipe) and `CVE-2024-21626` (`runc` CWD file descriptor leak).

---

## Appendices

### Appendix A: Core Code & Verification Documents
- **eBPF Probes & Collector:** [probes.h](../ebpf/probes.h), [probes.bpf.c](../ebpf/probes.bpf.c), [collector_shim.c](../ebpf/collector_shim.c), [events.py](../daemon/events.py), [ebpf_collector.py](../daemon/ebpf_collector.py)
- **Provenance & Simulator:** [provenance_dag.py](../daemon/provenance_dag.py), [telemetry_generator.py](../daemon/telemetry_generator.py), [dataset_corpus.py](../daemon/dataset_corpus.py)
- **GNN Engine:** [model.py](../gnn_engine/model.py), [dataset.py](../gnn_engine/dataset.py), [train.py](../gnn_engine/train.py), [inference.py](../gnn_engine/inference.py)
- **Mitigation & K8s Manifests:** [k8s_mitigation.py](../daemon/k8s_mitigation.py), [daemonset.yaml](../k8s/daemonset.yaml), [rbac.yaml](../k8s/rbac.yaml), [quarantine-networkpolicy.yaml](../k8s/quarantine-networkpolicy.yaml)
- **Dashboard & Audit Reports:** [server.py](../dashboard/server.py), [index.html](../dashboard/index.html), [DASHBOARD_REDESIGN_REPORT.md](../docs/DASHBOARD_REDESIGN_REPORT.md), [COMPLETE_SYSTEM_TEST_REPORT.md](../docs/COMPLETE_SYSTEM_TEST_REPORT.md)
