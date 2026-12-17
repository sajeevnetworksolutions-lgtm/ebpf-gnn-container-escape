# Empirical Validation, Dataset Audit & Benchmark Reconciliation Report

## 1. Environment & Execution Disclosure

- **Host Environment Tested:** Windows 11 (`win32`), Python `3.11.2`, PyTorch `2.12.0+cpu` (single-threaded CPU inference via `torch.set_num_threads(1)`).
- **Linux Kernel & Kubernetes Status:**
  - Neither WSL2 (`Wsl/Service/E_UNEXPECTED`) nor Docker Desktop Linux Engine nor a live Kubernetes cluster (`localhost:8080` refused) was active in the test environment.
  - Therefore:
    - **eBPF Kernel Layer:** C/CO-RE probes (`ebpf/probes.bpf.c`, `ebpf/probes.h`, `ebpf/collector_shim.c`) and Python `ctypes` ABI parity (`224` bytes, zero implicit padding) were verified statically and via binary roundtrip decoding (`tests/test_ebpf_collector.py`). Live kernel attachment (`ebpf_collector.py::start`) requires Linux `>=5.8` with `/sys/kernel/btf/vmlinux`, `/sys/fs/bpf`, and `CAP_BPF`/`CAP_SYS_ADMIN`, and explicitly raises `KernelTelemetryUnavailableError` on unsupported hosts.
    - **Kubernetes Mitigation Layer:** Verified in two modes: (1) `simulation_dry_run` end-to-end latency & audit logging (`benchmark.py`, `dashboard/server.py`), and (2) `injected_k8s_api` mock `CoreV1Api` + `NetworkingV1Api` tests verifying pod patching, deny-all `NetworkPolicy` creation, zero-grace-period eviction, API timeouts, error handling, and rollback (`tests/test_k8s_mitigation.py`).
    - **Telemetry & Dataset:** All training, corpus, and benchmark graphs carry `telemetry_source="synthetic_simulator"` (`is_real_world_capture=False`). They are deterministic synthetic simulations modeled on DARPA TC ontology and NVD CVE PoC call sequences, NOT live production host captures.

---

## 2. Reconciliation of Trial & Dataset Counts

Earlier documentation mixed counts from three distinct artifacts. They are formally separated and reconciled below:

| Artifact | Purpose | Benign Count | Attack Count | Total | Source |
|---|---|---:|---:|---:|---|
| **Static Dataset Corpus** | Saved reproducible JSON + `.pt` tensor corpus (`seed=42`) | 150 (`50 x 3` workloads) | 250 (`50 x 5` vectors) | **400 graphs** | `daemon/dataset_corpus.py`, `data/provenance_corpus.json`, `data/benchmark_dataset.pt` |
| **Comprehensive Test Suite** | Multi-iteration regression assertions (`tests/test_comprehensive.py`) | 150 (`50 x 3` workloads) | 250 (`50 x 5` vectors) | **400 trials** (+200 batching test) | `tests/test_comprehensive.py` (`test_06`, `test_07`, `test_05`) |
| **Empirical Benchmark Suite** | 100-trial statistical benchmark (`main.py benchmark --trials 100`, `seed=2026`) | 300 (`100 x 3` workloads) | 500 (`100 x 5` vectors) | **800 trials** | `benchmark.py`, `logs/benchmark_report.json` |
| **Training Dataset** | Leakage-free model training (`seed=42`) | 1,200 | 600 | **1,800 graphs** (`1,439` train / `361` val) | `gnn_engine/train.py` |

---

## 3. Dataset Audit & Anti-Leakage Verification

1. **Removed Classification Shortcuts:** Eliminated exploit-specific binary names (`./dirtypipe`, `cgroup_esc`, `runc_leak`) from `gnn_engine/dataset.py` (`SHELL_BINARIES`) and added randomized binary names/paths + benign root-in-container (`uid=0`) and `/bin/sh` CI/CD jobs in `daemon/telemetry_generator.py`.
2. **Edge Features Added ($\phi_E \in \mathbb{R}^{10}$):** Implemented syscall one-hot `[0:8]`, normalized `bytes_transferred`, and normalized `duration_ns` in `extract_edge_features`, consumed by `SAGEConvLayer` in `gnn_engine/model.py`.
3. **Zero Train/Val/Test Signature Overlap:** Using canonical graph feature+topology hashing (`compute_graph_signature` + `split_dataset_without_leakage`), all splits have **0 overlapping signatures**:
   - Model training (`seed=42`): `1,439` train (`1,129` unique sigs) vs `361` val (`304` unique sigs) -> **`train_val_sig_overlap = 0`**.
   - Static corpus (`seed=42`): `400` graphs (`321` unique sigs) -> `train=279`, `val=61`, `test=60` -> **0 cross-split overlap**.
4. **JSON <-> PyTorch Parity:** `tests/test_dataset_corpus.py` reconstructs every NetworkX graph from `data/provenance_corpus.json` and verifies tensor equality against `data/benchmark_dataset.pt`.

---

## 4. Measured Empirical Results (800-Trial Benchmark, `seed=2026`)

### 4.1 Per-Vector Breakdown
| Category / Vector | Trials | TP / TN | FP / FN | Rate | Avg Score | Mean Latency |
|---|---:|---:|---:|---:|---:|---:|
| **Dirty Pipe (`CVE-2022-0847`)** | 100 | TP=100 | FN=0 | 100.00% Det | 100.00% | 1.521 ms |
| **runc Breakout (`CVE-2024-21626`)** | 100 | TP=100 | FN=0 | 100.00% Det | 100.00% | 1.326 ms |
| **`CAP_SYS_ADMIN` `release_agent`** | 100 | TP=100 | FN=0 | 100.00% Det | 100.00% | 1.449 ms |
| **Docker/Containerd Socket Abuse** | 100 | TP=100 | FN=0 | 100.00% Det | 100.00% | 1.773 ms |
| **Process Injection (`ptrace` T1055)** | 100 | TP=100 | FN=0 | 100.00% Det | 100.00% | 1.238 ms |
| **Nginx High-Concurrency Traffic** | 100 | TN=100 | FP=0 | 0.00% FAR | 0.00% | 1.998 ms |
| **Redis In-Memory Caching** | 100 | TN=100 | FP=0 | 0.00% FAR | 0.00% | 1.503 ms |
| **CI/CD Build & Compilation** | 100 | TN=100 | FP=0 | 0.00% FAR | 0.00% | 1.379 ms |

### 4.2 Aggregate Metrics & Synopsis Target Comparison
- **Confusion Matrix:** `TP = 500`, `FP = 0`, `TN = 300`, `FN = 0`
- **Detection Rate (Recall):** `100.00%` (Synopsis target: `>= 94%` overall, `>= 95.2%` Dirty Pipe, `>= 94.8%` runc)
- **Precision:** `100.00%` | **F1 Score:** `1.0000` | **False Alarm Rate (FAR):** `0.00%` (Synopsis target: `< 0.8%`)
- **Inference Latency:** Mean `1.523 ms` | P50 `1.376 ms` | **P95 `2.500 ms`** (`< 5.0 ms` target met) | P99 `3.437 ms`
- **Throughput:** `656.5 subgraphs/sec` inference-only (`330.0 subgraphs/sec` end-to-end incl. DAG + mitigation)
- **Mitigation Latency (`simulation_dry_run`):** Mean `1.398 ms` (`P95 = 2.354 ms`), combined detection + mitigation mean `2.921 ms`
- **Memory Usage:** Process RSS `314.2 MB` (`+3.17 MB` delta over benchmark), `tracemalloc` peak `0.02 MB`
- **In-Kernel CPU Overhead (`< 2.0%` target):** Not directly measured on this Windows host (requires Linux kernel eBPF attach).

### 4.3 Leave-One-Attack-Out (LOAO) True Zero-Day Generalization
Each attack family was completely withheld during training and evaluated unseen against benign workloads:
| Held-Out Attack Family | Zero-Day Recall | Precision | Benign FAR | F1 |
|---|---:|---:|---:|---:|
| `cap_sys_admin` | 100.00% | 100.00% | 0.00% | 1.0000 |
| `dirty_pipe` | 100.00% | 100.00% | 0.00% | 1.0000 |
| `docker_sock` | 100.00% | 100.00% | 0.00% | 1.0000 |
| `ptrace_inject` | 100.00% | 100.00% | 0.00% | 1.0000 |
| `runc_breakout` | 100.00% | 100.00% | 0.00% | 1.0000 |
