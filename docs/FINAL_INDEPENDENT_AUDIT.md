# Final Independent Audit Report — `eBPF-GNN`

- **Project:** Zero-Day Container Escape and Privilege Escalation Detection in Kubernetes Using eBPF-Derived System Provenance Graphs and Graph Neural Networks
- **Repository:** `https://github.com/sajeevnetworksolutions-lgtm/ebpf-gnn-container-escape`
- **Audited Baseline Commit:** `d9a2e2f`
- **Audit Environment:** Windows 11 (`win32`), Python `3.11.2`, PyTorch `2.12.0+cpu` (`torch.set_num_threads(1)` for single-subgraph streaming inference)

---

## 1. Component Classification Summary

| Component | Classification | Verification Evidence |
|---|---|---|
| Research baseline & traceability (`docs/RESEARCH_BASELINE.md`) | **Independently verified** | Audited against `MTech_CyberSecurity_Project2_Synopsis (1).pdf` (primary available baseline; no separate full published paper file exists in repo). |
| Ctypes ABI & userspace decoder (`daemon/events.py`, `daemon/ebpf_collector.py`) | **Independently verified** | Verified 224-byte zero-padding struct alignment, NUL-string truncation, ring-buffer timestamp reordering, decode-error handling, and explicit failure on non-Linux hosts. |
| Provenance DAG (`daemon/provenance_dag.py`) | **Independently verified** | Verified all 7 syscall event types, deduplication, edge aggregation, cycle prevention, missing-parent tolerance, bounded causal slicing, pruning, and 250-graph batching. |
| Edge-conditioned GraphSAGE (`gnn_engine/model.py`, `dataset.py`, `train.py`, `inference.py`) | **Independently verified** | Re-trained from scratch with `seed=42`; bit-for-bit parameter parity (`max_diff = 0.0`) with committed weights; `weights_only=True` safe loading enforced. |
| Deterministic synthetic dataset (`daemon/dataset_corpus.py`, `data/*`) | **Simulation-tested / Independently verified** | Regenerated bit-for-bit (`SHA256: 13F37128...`); 400 graphs (`150` benign, `250` attack), 321 unique signatures, 0 cross-split leakage, 100% JSON $\leftrightarrow$ PyTorch parity. *Synthetic simulator telemetry only.* |
| 800-trial benchmark & 5-fold LOAO (`benchmark.py`, `logs/benchmark_report.json`) | **Simulation-tested / Independently verified** | Reproduced from fresh clone and post-hardening repo (`TP=500, FP=0, TN=300, FN=0`; P95 latency `0.964 ms`–`1.464 ms`). *Evaluated on synthetic traces.* |
| K8s mitigation controller (`daemon/k8s_mitigation.py`, `k8s/*.yaml`) | **Simulation-tested** | Verified via `simulation_dry_run` + `injected_k8s_api` mock `CoreV1Api`/`NetworkingV1Api` tests (policies, timeouts, errors, rollback, `kube-system` guard, JSONL audit). **Not verified on a live Kubernetes cluster.** |
| SOC Dashboard & REST API (`dashboard/server.py`, `dashboard/index.html`) | **Independently verified** | Tested via automated HTTP integration tests + live browser verification (`http://127.0.0.1:8080/`). Verified Light Mode UI, Vis.js DAG, MITRE badges, alerts table, and security controls. |
| Live Linux eBPF kernel probes (`ebpf/probes.bpf.c`, `collector_shim.c`) | **Implemented / Blocked by environment** | C source and CO-RE compatibility fixes implemented, but **not compiled or attached** on this Windows host (`WSL2` returned `Wsl/Service/E_UNEXPECTED`, `clang`/`bpftool` absent, Docker Desktop stopped). |
| Real Kubernetes cluster deployment (`k8s/daemonset.yaml`, `rbac.yaml`) | **Implemented / Blocked by environment** | Manifests implemented and hardened, but **not deployed** (`kind`/`minikube`/`k3d` absent, no running cluster). |

---

## 2. Fresh GitHub Clone Verification

1. Cloned `https://github.com/sajeevnetworksolutions-lgtm/ebpf-gnn-container-escape.git` (`d9a2e2f`) into an isolated clean directory (`ebpf-gnn-audit-clone`).
2. Verified presence of all 41 repository files (`ebpf/`, `daemon/`, `gnn_engine/` including `ebpf_gnn_best.pt`, `dashboard/`, `data/`, `docs/`, `k8s/`, `logs/`, `tests/`).
3. Verified all tests execute solely within the fresh clone without referencing the development workspace.
4. **Dependency Note:** Core runtime dependencies (`torch`, `networkx`, `numpy`, `scikit-learn`, `psutil`, `tabulate`, `tqdm`, `pytest`) are present. Optional `kubernetes` Python client is not installed on this host (mitigation controller cleanly operates in `simulation_dry_run` or `injected_k8s_api` mode); `pip check` flagged unrelated pre-existing global packages (`botocore`, `jax`, `mediapipe`, `shap`), none used by `ebpf-gnn`.

---

## 3. Automated Test Reproduction (`python -m pytest -v`)

- **Fresh Clone (`d9a2e2f`):** **33 passed, 0 failed, 0 skipped** in `7.59s` across all 8 test modules.
- **Post-Hardening Final Suite:** **35 passed, 0 failed, 0 skipped** in `7.28s` (added `test_protected_namespace_guard` and `test_dataset_endpoint_error_handling_and_security_controls`):
  - `tests/test_comprehensive.py`: 11 passed
  - `tests/test_dashboard_api.py`: 3 passed
  - `tests/test_dataset_corpus.py`: 1 passed
  - `tests/test_ebpf_collector.py`: 4 passed
  - `tests/test_gnn_engine.py`: 3 passed
  - `tests/test_k8s_mitigation.py`: 4 passed
  - `tests/test_pipeline.py`: 5 passed
  - `tests/test_provenance_dag.py`: 4 passed

---

## 4. Dataset Reproducibility & Audit

Regenerated via `python -u daemon/dataset_corpus.py` (`seed=42`) inside the fresh clone:
- **Exact Determinism:** `data/provenance_corpus.json` SHA-256 matched committed file identically:
  `13F371288A2CE5BF4D87851BBC833230C0738474596BDB662DEB48575B651A03`
- **Counts & Splits:** `400` total graphs (`150` benign: `50x3`; `250` attack: `50x5`), `321` unique canonical graph signatures, `train=279`, `val=61`, `test=60`, **0 cross-split signature overlap**.
- **JSON $\leftrightarrow$ PyTorch Parity:** Verified for all 400 records (`torch.allclose` on `x` and `edge_attr`, `torch.equal` on `edge_index`, exact label match).
- **Telemetry Labeling:** Every record explicitly sets `telemetry_source="synthetic_simulator"` and `is_real_world_capture=False`.
- **Feature Separability Limitation:** Independent feature inspection on the `1,800`-graph training set (`seed=42`) confirmed:
  - Benign max `feat[10]` (`is_host_ns`) = `0.0` vs. Attack min per-graph max `feat[10]` = `1.0`.
  - Benign max `feat[7]` (`CAP_SYS_ADMIN`), `feat[8]` (`CAP_SYS_PTRACE`), `feat[14]` (`is_sensitive`) = `0.0`.
  - Thus, while binary-name shortcuts were removed, the current synthetic workload generator never emits legitimate host-namespace DaemonSets or benign `/etc/passwd` reads, making class separation artificially clean compared to noisy production clusters.

---

## 5. Model Reproducibility

Retrained from scratch via `python -u main.py train --epochs 30 --seed 42` in the fresh clone:
- **Architecture:** 3-layer Edge-Conditioned GraphSAGE (`node_in_dim=16`, `edge_in_dim=10`, `hidden_dim=64`, residual skip connections, vectorized mean + `scatter_reduce_("amax")` readout, 3-layer MLP head, classification threshold `0.70`).
- **Training Config:** `BCEWithLogitsLoss(pos_weight=2.0)`, `AdamW(lr=0.002, weight_decay=1e-4)`, `CosineAnnealingLR(T_max=30)`.
- **Train/Val Split:** `1,439` train (`1,129` unique sigs) / `361` val (`304` unique sigs), **`train_val_sig_overlap = 0`**.
- **Weight Parity:** Max absolute tensor difference vs. committed `ebpf_gnn_best.pt` = **`0.0`** (exact bit-for-bit reproducibility).
- **Validation Metrics:** Training loss `0.0000` (epoch 5–30), Validation `BCEWithLogitsLoss = 1e-08`, Accuracy `100.00%`, Precision `100.00%`, Recall `100.00%`, F1 `1.0000`, ROC-AUC `1.0000`, FAR `0.00%`, Validation Confusion Matrix: `TP=96, FP=0, TN=265, FN=0`.

---

## 6. Empirical Benchmark & LOAO Comparison (`--trials 100`, `seed=2026`)

| Metric | Previously Reported (`d9a2e2f`) | Fresh Clone Audit (`d9a2e2f`) | Final Post-Hardening Run |
|---|---:|---:|---:|
| Attack / Benign / Total Trials | 500 / 300 / 800 | 500 / 300 / 800 | 500 / 300 / 800 |
| Confusion Matrix | TP=500, FP=0, TN=300, FN=0 | TP=500, FP=0, TN=300, FN=0 | TP=500, FP=0, TN=300, FN=0 |
| Detection Rate / Precision / F1 / FAR | 100% / 100% / 1.00 / 0% | 100% / 100% / 1.00 / 0% | 100% / 100% / 1.00 / 0% |
| Mean Inference Latency | 1.523 ms | 0.735 ms | 1.044 ms |
| P50 / P95 / P99 Latency | 1.376 / 2.500 / 3.437 ms | 0.722 / 0.964 / 1.395 ms | 0.998 / 1.464 / 1.737 ms |
| Inference Throughput | 656.5 graphs/sec | 1,360.0 graphs/sec | 957.5 graphs/sec |
| Mitigation Step Mean / P95 (`simulation_dry_run`) | 1.398 / 2.354 ms | 0.821 / 0.997 ms | 1.064 / 1.396 ms |
| Process RSS (Delta) / Tracemalloc Peak | 314.2 MB (+3.17 MB) / 0.02 MB | 314.0 MB (+3.26 MB) / 0.02 MB | 314.8 MB (+3.16 MB) / 0.02 MB |

- **Latency Variance Note:** Single-threaded CPU micro-benchmarks on Windows vary between `0.73 ms` and `1.52 ms` mean depending on host CPU load; all three runs stay well below the `< 5.0 ms` P95 target.
- **5-Fold Leave-One-Attack-Out (LOAO):** Every held-out unseen attack family (`cap_sys_admin`, `dirty_pipe`, `docker_sock`, `ptrace_inject`, `runc_breakout`) achieved `100.00%` zero-day recall, `100.00%` precision, `0.00%` benign FAR, and `F1 = 1.0000`. As noted in Section 4, this reflects strong synthetic transfer across shared host-namespace/privilege graph patterns and does not imply 100% zero-day recall on noisy real-world kernel traces.

---

## 7. Live Linux eBPF & Real Kubernetes Environment Diagnostics

- **Observed Environment Blockers:**
  - `wsl -d kali-linux` failed with `Wsl/Service/E_UNEXPECTED` (WSL `2.2.4.0` installed, kernel `5.15.153.1-2`, but distros failed to boot).
  - `com.docker.service` is `Stopped`; Docker Desktop Linux Engine pipe (`//./pipe/dockerDesktopLinuxEngine`) unavailable.
  - `clang`, `gcc`, `bpftool`, `kind`, `minikube`, and `k3d` are not installed; `kubectl config get-contexts` is empty.
- **Live Kernel eBPF Status:** **Blocked by environment** on this Windows host. Static C fixes applied in `ebpf/probes.bpf.c` (CO-RE `cap_effective.val` vs `cap_effective.cap[0..1]` portability across kernel 5.x and 6.3+).
- **Reproducible Linux + Kind Verification Procedure:**
  ```bash
  # On Ubuntu 22.04/24.04 (Linux >= 5.8 with BTF enabled):
  sudo apt-get update && sudo apt-get install -y clang llvm libbpf-dev libelf-dev linux-tools-common bpftool python3-pip
  git clone https://github.com/sajeevnetworksolutions-lgtm/ebpf-gnn-container-escape.git
  cd ebpf-gnn-container-escape
  pip3 install -r requirements.txt
  make -C ebpf
  sudo python3 main.py collect

  # Optional local Kubernetes test cluster with kind:
  kind create cluster --name ebpf-gnn-lab
  docker build -t antigravity/ebpf-gnn:v1 .
  kind load docker-image antigravity/ebpf-gnn:v1 --name ebpf-gnn-lab
  kubectl apply -f k8s/rbac.yaml -f k8s/quarantine-networkpolicy.yaml -f k8s/daemonset.yaml
  ```

---

## 8. SOC Dashboard End-to-End Verification

Verified live in browser against `http://127.0.0.1:8080/` (Light Mode) plus `tests/test_dashboard_api.py`:
- **REST Endpoints Verified:** `GET /`, `GET /api/health`, `GET /api/metrics`, `GET /api/alerts`, `GET /api/dataset`, `GET /api/simulate?scenario=...` (all 8 scenarios), `POST /api/events`, `POST /api/mitigate` (`mitigate` & `rollback`), plus HTTP `400` / `401` / `404` error handling.
- **Live Browser Flow Observed:**
  1. Initial `nginx` load: `SECURE`, `0.0%` score, `SOURCE: synthetic_simulator`, `K8s: simulation_dry_run` (cold first-call inference latency `104.23 ms`; warm inference calls `1.28 ms`–`4.79 ms`).
  2. `dirty_pipe`: `ESCAPED!`, `100.0%`, `T1068`, `QUARANTINE_AND_EVICT` (`3.93 ms` mitigation).
  3. `runc_leak`: `ESCAPED!`, `100.0%`, `T1611`, `QUARANTINE_AND_EVICT` (`1.46 ms` mitigation).
  4. `docker_sock`: `ESCAPED!`, `100.0%`, `T1610`, `QUARANTINE_AND_EVICT` (`1.10 ms` mitigation).
  5. `ptrace`: `ESCAPED!`, `100.0%`, `T1055`, `QUARANTINE_AND_EVICT` (`2.57 ms` mitigation).
- **Verified Dashboard Screenshot:**

![Verified Light Mode SOC Dashboard](assets/soc_dashboard_verified.png)

---

## 9. Security & Reliability Audit Findings & Fixes Applied

| Issue Found | Severity | Resolution Applied |
|---|---|---|
| `torch.load(..., weights_only=False)` allowed pickle RCE on `.pt` load | **High** | Switched `gnn_engine/inference.py`, `dashboard/server.py`, and tests to **`weights_only=True`**. |
| SOC server bound to `0.0.0.0` with unauthenticated `POST /api/mitigate` & `POST /api/events` and no size cap | **High** | Defaulted bind to **`127.0.0.1`**, enforced **1 MiB** max body (`413`), max **500** events/batch, **RFC 1123** pod/namespace validation, security headers (`nosniff`, `DENY`, `no-referrer`), and optional **`EBPF_GNN_API_TOKEN`** Bearer auth (`hmac.compare_digest`). |
| No protection against deleting `kube-system` pods | **High** | Added `PROTECTED_NAMESPACES` guard (`kube-system`, `kube-public`, `kube-node-lease`) in `K8sMitigationController` returning `BLOCKED_PROTECTED_NAMESPACE`. |
| `k8s/daemonset.yaml` enabled `privileged: true` and RW `/sys` & `/sys/kernel/debug` | **Medium** | Disabled `privileged: false` (retaining scoped `BPF`, `PERFMON`, `SYS_RESOURCE`, `SYS_ADMIN`) and mounted `/sys` and `/sys/kernel/debug` as `readOnly: true`. |
| `ebpf/probes.bpf.c` `BPF_CORE_READ_INTO` on `kernel_cap_t` could fail on kernel 5.x vs 6.3+ | **Medium** | Updated to `bpf_core_field_exists(cred->cap_effective.val)` dual-branch CO-RE read. |
| **Remaining Known Limitations** | **Advisory** | (1) `dashboard/index.html` loads Tailwind/Vis.js/Lucide from external CDNs without SRI hashes (bundle locally for air-gapped clusters); (2) `ebpf/probes.bpf.c` `trace_vfs_write` captures leaf `dentry->d_name` rather than full reconstructed `/etc/passwd` path; (3) `k8s/daemonset.yaml` uses `:latest` tag and `ClusterRole` is cluster-wide (scope to non-system namespaces in production); (4) `Dockerfile` / `docker-compose.yml` was not rebuilt because Docker Engine is stopped. |

---

## 10. Final Academic Readiness Verdict

**Verdict: Ready for M.Tech academic defense and submission as a simulation-validated prototype with full kernel/Kubernetes implementation artifacts.**

- **Strengths:** Clean architecture, mathematically faithful Eq. 1–3 implementation, zero train/val/test leakage, bit-for-bit dataset and model reproducibility, hardened API and checkpoint loading, 35/35 passing tests, and live Light Mode SOC dashboard.
- **Required Defense Disclosure:** Present all quantitative metrics (`100%` detection, `0%` FAR, `~1 ms` latency, `100%` LOAO) explicitly as **synthetic simulator results**, and note that live Linux eBPF kernel attachment (`<2%` CPU overhead claim) and real Kubernetes cluster eviction remain to be executed on a Linux $\ge 5.8$ + Kind/Minikube host using the provided build and deployment manifests.
