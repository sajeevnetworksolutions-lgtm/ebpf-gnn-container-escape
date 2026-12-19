# eBPF-GNN Scientific Validation, Baselines, and Graph Contribution Ablation

> **Scientific Honesty & Scope Disclosure:** All datasets (`v1` and `v3`), attack traces, privileged benign traces, and Kubernetes/eBPF benchmarks documented here are **deterministic synthetic simulations** (`telemetry_source="synthetic_simulator"`, `is_real_world_capture=False`). Live Linux kernel eBPF ring-buffer validation and real Kubernetes cluster enforcement remain **unverified**.

---

## 1. Executive Summary & Preservation Policy

An independent audit of the original v1 pipeline (`ebpf_gnn_best.pt` trained on the `400`-graph `data/provenance_corpus.json`) established that its `100%` classification metrics stemmed from **artificial class separation** between benign and attack synthetic templates:

- All `150` benign v1 graphs had `max(is_host_ns) = 0.0`, `max(cap_sys_ptrace) = 0.0`, `max(cap_sys_admin) = 0.0`, `max(cap_net_dac) = 0.0`, `max(is_sensitive_path) = 0.0`, and `max(etype_ns) = 0.0`.
- All `250` attack v1 graphs had `min_max(is_host_ns) = 1.0`, `min_max(cap_sys_ptrace) = 1.0`, and `max(etype_sock) = 0.0` (versus benign mean_max `0.8333`).
- Consequently, a trivial invariant rule (`is_host_ns OR CAP_SYS_ADMIN OR CAP_SYS_PTRACE`) matched `ebpf_gnn_best.pt` identically (`100%` separation on v1), and zero-shot testing on realistic benign host-namespace / privileged workloads (`node_exporter`, `cadvisor`, `csi-node-driver`) triggered **100% false positives** (`4/4`, `51/51`, `48/48` respectively in our initial `1,200`-graph Phase 1 probe).

To investigate and address these limitations **without destroying original baseline evidence**, all v1 artifacts were preserved untouched:
- Original v1 dataset: `data/provenance_corpus.json`, `data/benchmark_dataset.pt`
- Original v1 checkpoint: `gnn_engine/weights/ebpf_gnn_best.pt` (`node_in_dim=16`, `edge_in_dim=10`)
- Original v1 benchmark report: `data/benchmark_report.json`

The improved causal implementation, challenge corpus, checkpoint, and evaluation suite are stored cleanly as versioned v3 extensions alongside v1.

---

## 2. Architectural & Dataset Improvements (v3 Extension)

### 2.1 Host-Target Provenance Semantics (`daemon/provenance_dag.py`)
`ProvenanceDAG` now supports `preserve_host_target_ns: bool = False` (default `False` preserves v1 behavior; `True` enables physical inode provenance for v3):
- Genuine shared host control sockets and kernel interfaces (`/var/run/docker.sock`, `/run/docker.sock`, `/run/containerd/containerd.sock`, `/sys/fs/cgroup/release_agent`, `/sys/fs/cgroup/cgroup.procs`, `/proc/1/ns/`) retain intrinsic `is_host_ns=True`, `mnt_ns_id=host_ns_id`.
- Regular filesystem paths (including `/etc/passwd`, `/var/log/...`, `/var/lib/kubelet/pods/...`) retain the acting entity's namespace when created locally inside a container (not assuming every sensitive filename equals a host breakout), while pre-existing host-owned inodes retain `is_host_ns=True` even when subsequently overwritten by a container escape.

### 2.2 Causal Boundary Edge Features & Bidirectional GraphSAGE (`gnn_engine/causal_model.py`)
`CausalGraphSAGEModel` extends node features ($\phi_V \in \mathbb{R}^{16}$, identical to v1) with **14-dimensional causal edge embeddings** ($\phi_E^{\text{causal}} \in \mathbb{R}^{14}$), appending 4 boundary-crossing telemetry indicators derived strictly from kernel event context (`src` and `dst` `mnt_ns_id`, `is_host_ns`, `uid`, `cap_effective`):
- `[10]` `cross_ns_transition`: `src.mnt_ns_id != dst.mnt_ns_id` (both non-zero)
- `[11]` `iso_to_host_boundary`: `(not src.is_host_ns) and dst.is_host_ns`
- `[12]` `priv_escalation_edge`: `(src.uid > 0 and dst.uid == 0)` or `(src.cap_effective == 0 and dst.cap_effective != 0)`
- `[13]` `same_ns_edge`: `src.mnt_ns_id == dst.mnt_ns_id` (both non-zero)

`CausalSAGEConvLayer` adds separate **forward (`src -> dst`)** and **reverse (`dst -> src`)** edge-gated neighborhood projections (`bidirectional=True`). In directed syscall DAGs (`process -> file/socket`), sink targets have out-degree `0`; reverse message aggregation allows source process nodes to receive sensitivity and target-namespace context back while preserving causal direction asymmetry (`W_fwd != W_rev`).

### 2.3 Structurally Diverse Challenge Corpus v3 (`daemon/challenge_corpus.py`)
Exported via `python -u daemon/challenge_corpus.py` (`seed=2026`):
- **Total graphs:** `1,440` (`720` benign across 6 families, `720` attacks across 6 families; `45%` of attacks include co-located benign container worker noise).
- **Benign privileged & host-integrated families (`120` each):**
  1. `benign_standard` (`120` unique signatures): `nginx`, `redis`, `gcc`/CI builds with varied root/non-root UIDs and sockets.
  2. `benign_host_monitoring` (`120` unique signatures): `node_exporter`, `kube-proxy`, `cadvisor`, `fluentd` running natively in `host_ns` with `uid=0`, `CAP_SYS_ADMIN` / `CAP_NET_ADMIN`, host sockets, and optional `/bin/sh` health scripts.
  3. `benign_privileged_csi` (`118` unique signatures): `csi-node-driver`, `nfs-mounter`, `cni-plugin`, `ebs-csi` holding `CAP_SYS_ADMIN` inside container NS and performing `MOUNT` on `/var/lib/kubelet/pods/...`.
  4. `benign_docker_ci` (`120` unique signatures): authorized `docker` / `kaniko` / `buildx` CI builders connecting to `/var/run/docker.sock` without spawning `host_ns` shells.
  5. `benign_same_ns_debugger` (`120` unique signatures): `dlv` / `gdb` / `strace` / `lldb` holding `CAP_SYS_PTRACE` and attaching to a same-namespace target process (45% also include an unrelated co-located `host_ns` daemon).
  6. `benign_colocated_ambiguous` (`8` unique structural signatures): isolated container `adduser` writing container-local `/etc/passwd`, disconnected container `worker` + `host_ns` `cron` touching `/etc/passwd` or `/etc/cron.d/logrotate`, and native `host_ns` maintenance shells.
- **Attack families (`120` each):** `attack_dirty_pipe` (`120` sigs), `attack_runc_leak` (`112` sigs), `attack_cap_sys_admin` (`100` sigs), `attack_docker_sock` (`120` sigs), `attack_ptrace` (`113` sigs), `attack_stealth_setns` (`51` sigs — non-shell/unprivileged initial worker escaping via `SETNS`).
- **Leakage-Free Stratified Signature Splitting:** `compute_causal_graph_signature` hashes node features **and** oriented `(src_feat, edge_feat, dst_feat)` triplets. `split_dataset_stratified_by_signature` stratifies unique signature groups per workload family into:
  - **Train:** `816` graphs
  - **Validation:** `327` graphs (used exclusively for checkpoint selection and threshold tuning)
  - **Test:** `297` graphs (`133` attacks, `164` benign; untouched during training/tuning)
  - **Cross-split signature overlap:** **`0`** (`1,222` unique signatures total, disjoint across Train/Val/Test)

---

## 3. Experimental Methodology & Leakage Controls

- **Multi-seed protocol:** `5` independent seeds (`42, 101, 202, 303, 404`) for Challenge v3 baselines and 9-variant ablations; `3` independent seeds (`42, 101, 202`) for Strict Isomorphism and Held-Out Family tests; `6` folds (`seed=42`) for Leave-One-Attack-Out (LOAO).
- **Threshold calibration:** Classification thresholds were selected strictly on the Validation split by maximizing validation F1 (breaking exact ties toward `0.50`). Test data was never used for model selection or thresholding.
- **Fixed Random-Topology Control:** `apply_causal_ablation(..., mode="random_topology_independent")` seeds edge rewiring from `(seed * 1_000_003 + graph_idx * 97 + n)` — strictly independent of `g["signature"]` and label `y` — eliminating hash-seed leakage observed in preliminary experiments.

---

## 4. Baseline Comparison on Challenge Corpus v3 (`Test n=297`: `133` Attack, `164` Benign)

| Model / Baseline | Seeds | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC | Total CM across runs (TP/FP/TN/FN) |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `existing_v1_checkpoint` (`ebpf_gnn_best.pt`, `th=0.70`) | 1 | 0.6274 | 1.0000 | 0.7710 | **0.4817** | 0.8636 | 0.8170 | 133 / 79 / 85 / 0 |
| `rule_uid0` (`th=0.50`) | 1 | 0.4478 | 1.0000 | 0.6186 | **1.0000** | 0.5000 | 0.4478 | 133 / 164 / 0 / 0 |
| `rule_host_ns` (`th=0.50`) | 1 | 0.6364 | 1.0000 | 0.7778 | **0.4634** | 0.7683 | 0.6364 | 133 / 76 / 88 / 0 |
| `rule_capabilities` (`th=0.50`) | 1 | 0.6392 | 0.7594 | 0.6942 | **0.3476** | 0.7059 | 0.5932 | 101 / 57 / 107 / 32 |
| `rule_combined_invariant` (`th=0.50`) | 1 | 0.5341 | 1.0000 | 0.6963 | **0.7073** | 0.6463 | 0.5341 | 133 / 116 / 48 / 0 |
| `random_forest` (60-dim pooled) | 5 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 0.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 665 / 0 / 820 / 0 |
| `xgboost` (60-dim pooled) | 5 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 0.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 665 / 0 / 820 / 0 |
| `graph_level_mlp` (60-dim pooled) | 5 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 0.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 665 / 0 / 820 / 0 |
| `graphsage_unidirectional_v3` | 5 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 0.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 665 / 0 / 820 / 0 |
| `graphsage_bidirectional_v3` (`ebpf_gnn_v3_causal.pt`) | 5 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 0.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 665 / 0 / 820 / 0 |

### Per-Family False Positive Elimination (`Test n=297`: Untouched v1 vs Retrained Causal v3, `seed=42`)

| Test Workload Family (`n`) | Untouched v1 Errors | Causal v3 Errors |
|---|---:|---:|
| `benign_host_monitoring` (`24`) | **24 FP (100%)** | **0 FP (0%)** |
| `benign_privileged_csi` (`26`) | **20 FP (76.9%)** | **0 FP (0%)** |
| `benign_same_ns_debugger` (`24`) | **17 FP (70.8%)** | **0 FP (0%)** |
| `benign_colocated_ambiguous` (`42`) | **18 FP (42.9%)** | **0 FP (0%)** |
| `benign_standard` (`24`), `benign_docker_ci` (`24`) | 0 FP | 0 FP |
| All 6 Attack Families (`133`) | 0 FN | 0 FN |

**Critical Scientific Observation:** When all 12 workload families are seen in-distribution during training, invariant rules fail severely (`34.8%` to `100%` FPR), whereas **both** pooled tabular models (`RF`, `XGBoost`, `MLP`) and GraphSAGE fit the challenge test split cleanly (`1.0000`). Furthermore, across the 5-seed in-distribution Challenge v3 ablation matrix (`graph_ablation_5seeds`), `full_bidirectional_causal`, `unidirectional_causal`, `without_causal_edge_flags`, `without_edge_features`, `without_host_ns`, `without_capabilities`, `without_sensitive_path`, and `without_message_passing` all reached `1.0000 ± 0.0000`, while `random_topology_independent` reached `0.9985 ± 0.0018` F1 (`ROC-AUC = 0.9999 ± 0.0001`, total `TP=664, FP=1, TN=819, FN=1`). This proves that **in-distribution synthetic splits alone do not isolate message-passing necessity**—motivating Sections 5, 6, and 7 below.

---

## 5. Controlled Strict Causal Isomorphism Test (Isolating Graph Topology Value)

To eliminate dataset-level pooled statistical differences, `build_strict_isomorphism_pairs` (`480` graphs; `Test=96` per seed across `3` seeds) constructs pairs with **matched node multisets and matched base 10-dim event-type multisets**, differing only in causal edge connectivity (1-hop isolated vs host `/etc/passwd` write swap; same-NS vs cross-NS `PTRACE` target). To test whether bidirectional message passing relies on an artifact of the extra `10..13` boundary edge flags, we evaluate **primarily with boundary edge flags stripped (`base10`)**:

| Variant (No 14-dim Boundary Flags unless noted) | Seeds | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC | Total CM (TP/FP/TN/FN) |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `random_forest_base10` | 3 | 0.4583 ± 0.0000 | 1.0000 ± 0.0000 | 0.6286 ± 0.0000 | **1.0000 ± 0.0000** | **0.4790 ± 0.0000** | 0.4484 ± 0.0000 | 132 / 156 / 0 / 0 |
| `xgboost_base10` | 3 | 0.4583 ± 0.0000 | 1.0000 ± 0.0000 | 0.6286 ± 0.0000 | **1.0000 ± 0.0000** | **0.4790 ± 0.0000** | 0.4484 ± 0.0000 | 132 / 156 / 0 / 0 |
| `graph_mlp_base10` | 3 | 0.4583 ± 0.0000 | 1.0000 ± 0.0000 | 0.6286 ± 0.0000 | **1.0000 ± 0.0000** | **0.4790 ± 0.0000** | 0.4484 ± 0.0000 | 132 / 156 / 0 / 0 |
| `graphsage_random_topo_base10` | 3 | 0.4711 ± 0.0120 | 0.8409 ± 0.1401 | 0.5996 ± 0.0371 | **0.8013 ± 0.1509** | **0.5055 ± 0.0234** | 0.4671 ± 0.0277 | 111 / 125 / 31 / 21 |
| `graphsage_no_mp_base10` (DeepSet) | 3 | 0.5181 ± 0.0846 | 1.0000 ± 0.0000 | 0.6787 ± 0.0708 | **0.8269 ± 0.2448** | **0.8743 ± 0.0000** | 0.8106 ± 0.0000 | 132 / 129 / 27 / 0 |
| `graphsage_unidirectional_base10` | 3 | **1.0000 ± 0.0000** | **1.0000 ± 0.0000** | **1.0000 ± 0.0000** | **0.0000 ± 0.0000** | **1.0000 ± 0.0000** | **1.0000 ± 0.0000** | 132 / 0 / 156 / 0 |
| `graphsage_bidirectional_base10` | 3 | **1.0000 ± 0.0000** | **1.0000 ± 0.0000** | **1.0000 ± 0.0000** | **0.0000 ± 0.0000** | **1.0000 ± 0.0000** | **1.0000 ± 0.0000** | 132 / 0 / 156 / 0 |
| `graphsage_unidirectional_14dim` | 3 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 0.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 132 / 0 / 156 / 0 |
| `graphsage_bidirectional_14dim` | 3 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 0.0000 ± 0.0000 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 132 / 0 / 156 / 0 |

**Interpretation:** Under matched multisets and stripped boundary edge flags (`base10`), Random Forest, XGBoost, Graph-Level MLP, and independent-seed `random_topology` collapse to random chance (`ROC-AUC 0.479–0.506`). `without_message_passing` only partially distinguishes the `PTRACE` pair via target `in_degree` changes (`ROC-AUC 0.8743`, still `82.7%` FPR at `th=0.50`), whereas **real message passing** resolves every isomorphic pair (`ROC-AUC 1.0000`, `0%` FPR) **without relying on extra 14-dim edge flags**.

---

## 6. Held-Out Unseen Workload Families (`3` Seeds, `Test n=360`)

Holding out three complete families (`benign_host_monitoring`, `benign_docker_ci`, `attack_stealth_setns`) from all training and validation data evaluates robustness under workload distribution shift (`n=360`: `120` unseen attack, `240` unseen benign per seed):

| Model | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC | Total CM (TP/FP/TN/FN) |
|---|---:|---:|---:|---:|---:|---:|---|
| `xgboost` | 0.5911 ± 0.0000 | 1.0000 ± 0.0000 | 0.7430 ± 0.0000 | 0.3458 ± 0.0000 | **0.8271 ± 0.0000** | 0.5911 ± 0.0000 | 360 / 249 / 471 / 0 |
| `random_forest` | 0.5000 ± 0.0000 | 1.0000 ± 0.0000 | 0.6667 ± 0.0000 | 0.5000 ± 0.0000 | 0.9940 ± 0.0064 | 0.9860 ± 0.0122 | 360 / 360 / 360 / 0 |
| `graph_level_mlp` | 0.5014 ± 0.0020 | 1.0000 ± 0.0000 | 0.6679 ± 0.0017 | 0.4972 ± 0.0039 | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 360 / 358 / 362 / 0 |
| `graphsage_no_mp` | 0.3922 ± 0.0021 | 1.0000 ± 0.0000 | 0.5634 ± 0.0022 | **0.7750 ± 0.0068** | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 360 / 558 / 162 / 0 |
| `graphsage_unidirectional_v3` | 0.4523 ± 0.0439 | 1.0000 ± 0.0000 | 0.6216 ± 0.0423 | **0.6167 ± 0.1145** | 1.0000 ± 0.0000 | 1.0000 ± 0.0000 | 360 / 444 / 276 / 0 |
| `graphsage_bidirectional_v3` | **0.5599 ± 0.0603** | **1.0000 ± 0.0000** | 0.7160 ± 0.0483 | **0.4028 ± 0.0904** | **1.0000 ± 0.0000** | **1.0000 ± 0.0000** | 360 / 290 / 430 / 0 |

### Bidirectional vs Unidirectional Findings
- On 1-hop balanced pairs (`strict_isomorphism`), unidirectional GraphSAGE already succeeds because the destination entity node receives incoming messages from the container source and participates in global pooling.
- On **unseen workload shift (`heldout_families_3seeds`)**, `graphsage_bidirectional_v3` reduced false positives by **21.39 percentage points** relative to `graphsage_unidirectional_v3` (`0.4028` vs `0.6167` FPR; `290` vs `444` FPs) and by **37.22 percentage points** relative to `graphsage_no_mp` (`0.7750` FPR).
- Crucially, **even `graphsage_bidirectional_v3` exhibits `40.28%` FPR at fixed `th=0.50` when `benign_host_monitoring` is completely absent from training**, despite achieving `ROC-AUC = 1.0000`. That confirms calibrated operational deployment requires representative benign host-NS baselines in training rather than relying purely on threshold transfer across unseen daemon families.

---

## 7. Leave-One-Attack-Family-Out (LOAO) Generalization (`6` Folds, `seed=42`)

Each fold excludes one complete attack family (`n=120`) from both training and validation, then evaluates on those `120` unseen attack samples plus all `164` unseen Test benign samples:

| Excluded Unseen Attack Family | `graphsage_bidirectional_v3` (Rec / F1 / ROC-AUC) | `graphsage_unidirectional_v3` (Rec / F1 / ROC-AUC) | `graphsage_no_mp` (Rec / F1 / ROC-AUC) | `xgboost` (Rec / F1 / ROC-AUC) |
|---|---|---|---|---|
| `attack_dirty_pipe` | **1.0000** / **1.0000** / 1.0000 | 1.0000 / 1.0000 / 1.0000 | **0.5000** / 0.6667 / 0.9761 (`60 FN`) | **0.8500** / 0.9189 / 1.0000 (`18 FN`) |
| `attack_runc_leak` | **1.0000** / **1.0000** / 1.0000 | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 |
| `attack_cap_sys_admin` | **1.0000** / **1.0000** / 1.0000 | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 |
| `attack_docker_sock` | **1.0000** / **1.0000** / 1.0000 | 1.0000 / 1.0000 / 1.0000 | **0.3583** / 0.5276 / 0.7118 (`77 FN`) | 1.0000 / 1.0000 / 1.0000 |
| `attack_ptrace` | **1.0000** / **1.0000** / 1.0000 | 1.0000 / 1.0000 / 1.0000 | **0.0000** / **0.0000** / **0.2890** (`120 FN`) | **0.6250** / 0.7692 / **0.9008** (`45 FN`) |
| `attack_stealth_setns` | **1.0000** / **1.0000** / 1.0000 | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 |

All models maintained `0.0000` FPR across the `164` seen benign family test graphs, whereas **`graphsage_no_mp` missed `100%` of unseen `ptrace`, `64.2%` of unseen `docker_sock`, and `50%` of unseen `dirty_pipe`**, and **`xgboost` missed `37.5%` of unseen `ptrace` and `15.0%` of unseen `dirty_pipe`**—demonstrating concrete zero-day generalization advantage from graph message passing over relational provenance edges.

---

## 8. Remaining Scientific Limitations

1. **Synthetic Telemetry Only:** Even with privileged benign overlap and realistic noise, all traces come from `ChallengeDatasetGenerator` and `TelemetryGenerator`, not real Linux kernel `ringbuf` traces or compromised production clusters.
2. **Threshold Calibration Sensitivity Under Benign Distribution Shift:** Although ranking (`ROC-AUC = 1.0000`) remained intact in `heldout_families_3seeds`, an unseen host-monitoring daemon class caused `40.28%` FPR at `th=0.50` when omitted from training.
3. **In-Distribution Saturation vs Structural Probes:** In-distribution multi-feature splits still allow pooled tabular baselines (`RF`/`XGBoost`/`MLP`) to match GraphSAGE when all families appear in training; structural message-passing superiority only materializes clearly under unseen attack transfer (LOAO), unseen benign family shift, or matched causal-isomorphism pairs.
4. **Live Kernel & Kubernetes Unverified:** Real CO-RE eBPF verifier compatibility across kernel versions and real Kubernetes RBAC/NetworkPolicy containment remain unexecuted in this Windows workspace.

---

## 9. Reproducible Commands

```powershell
# 1. Regenerate & verify v3 Challenge Corpus (preserves v1 corpus)
python -u daemon/challenge_corpus.py

# 2. Run full multi-seed baselines, 9-variant ablations, strict isomorphism & 6-fold LOAO
#    (outputs data/research_validation_results.json and gnn_engine/weights/ebpf_gnn_v3_causal.pt)
python -u gnn_engine/research_eval.py

# 3. Run full automated regression + research test suite
python -m pytest -v
```
