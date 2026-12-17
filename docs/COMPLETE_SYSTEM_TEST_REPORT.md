# Complete End-to-End System Functional Test Report — `eBPF-GNN`

**Repository:** `https://github.com/sajeevnetworksolutions-lgtm/ebpf-gnn-container-escape`  
**Test Environment:** Windows 11 (`Python 3.11.2`, `torch 2.12.0+cpu`, `networkx 3.6.1`, `numpy 1.26.4`, `scikit-learn 1.9.1`, `psutil 5.9.4`)  
**Status Legend:**  
- `PASS` — Tested actively with observed execution evidence and verified behavior.  
- `FAIL` — Tested and failed without resolution.  
- `BLOCKED` — Could not execute live due to host OS / kernel / cluster limitations.  
- `SIMULATED` — Verified functionally through deterministic synthetic telemetry, mock Kubernetes API injection, or `simulation_dry_run` mode.  
- `NOT TESTED` — No verification performed.

---

## 1. Feature-by-Feature Functional Matrix

| Component / Feature | Status | Verification Evidence |
| :--- | :--- | :--- |
| Fresh-Clone Installation & Startup (`main.py info/collect/demo`) | **PASS** | Cloned to clean directory; `main.py info`, explicit non-Linux fail in `collect`, and `demo` exited `0` (clean clone removed after test). |
| C ABI / `ctypes` Struct Parity & RingBuf Reordering (`ebpf_collector.py`, `events.py`) | **PASS** | 224-byte layout parity with `ebpf/probes.h`, binary roundtrip, NUL truncation, timestamp reordering, drop accounting (`test_ebpf_collector.py`). |
| Live Linux Kernel eBPF Compilation & RingBuf Attachment (`probes.bpf.c`, `collector_shim.c`) | **BLOCKED** | Host is Windows 11; `wsl -d kali-linux` returned `Wsl/Service/E_UNEXPECTED`; `clang`/`gcc`/`bpftool` unavailable. |
| Streaming Provenance DAG (`daemon/provenance_dag.py`) | **PASS** | Verified parent-child ancestry, all 7 event types, missing-parent handling, dedup, cycle prevention, bounded slicing, sliding-window pruning, and 250 disjoint graphs (`test_provenance_dag.py`). |
| GraphSAGE GNN Inference & Robustness (`gnn_engine/model.py`, `dataset.py`, `inference.py`) | **PASS** | Verified $\phi_V \in \mathbb{R}^{16}$, $\phi_E \in \mathbb{R}^{10}$, batch-vs-single invariance, filename invariance, NaN/negative/unknown sanitization, empty graph handling (`test_gnn_engine.py`, `test_e2e_functional_stress.py`). |
| Dataset Corpus & Deterministic Splits (`daemon/dataset_corpus.py`) | **PASS** | Verified deterministic regeneration, JSON-to-PyTorch parity, signature-grouped split isolation, zero cross-split signature overlap (`test_dataset_corpus.py`). |
| 5 Attack Families + 3 Benign Workloads Detection | **SIMULATED** | Reached `100.00%` detection (`500/500`) and `0.00%` FAR (`300/300`) across synthetic telemetry + 5-fold LOAO (`logs/benchmark_report.json`). |
| Mitigation Engine Policies, Retry, Isolation & Rollback (`daemon/k8s_mitigation.py`) | **SIMULATED** | Verified `QUARANTINE_AND_EVICT`, `QUARANTINE_ISOLATE`, `ALERT_ONLY`, pod-scoped `NetworkPolicy` isolation, protected namespaces, bounded transient API retry, timeout non-retry, and rollback via injected mock API and dry-run (`test_k8s_mitigation.py`, `test_e2e_functional_stress.py`). |
| Live Kubernetes Cluster Execution (`kind` / `Minikube` / DaemonSet) | **BLOCKED** | `com.docker.service` stopped; `kind`/`minikube`/`k3d` unavailable on host. Real cluster pod eviction/NetworkPolicy state could not be tested. |
| REST API (`dashboard/server.py`) | **PASS** | Verified all 7 endpoints, JSON/type/length/bounds/container-ID validation, `401` auth enforcement, `429` sliding-window rate limiting, and `160` concurrent POSTs across `16` threads (`0` errors). |
| SOC Web Dashboard in Real Chromium (`dashboard/index.html`) | **PASS** | Verified Desktop (`1440x900`) and Mobile (`375x812`): `0` JS errors, `0` failed assets, `19/19` SVGs rendered, `0` overflow, all 8 scenario buttons, ingestion, mitigation, rollback, error banner, and reload persistence. |
| E2E Pipeline (Raw Event -> DAG -> GNN -> MITRE -> API -> Mitigation -> Audit) | **SIMULATED** | Verified end-to-end starting from raw `SysEvent` wire bytes through `ProvenanceDAG`, `BreakoutPredictor`, `K8sMitigationEngine`, and SOC API persistence (`test_04_end_to_end_collector_to_dashboard_workflow`), using synthetic events and `simulation_dry_run`. |
| Performance & 16-Thread Concurrency Stress | **PASS** | `200`-graph stream inference (`0.769 ms` mean / `0.930 ms` P95), `500`-event batch (`31.674 ms`), `160` concurrent POSTs at `519.2 req/sec`, `+1.82 MB` RSS delta (`logs/functional_test_results.json`). |
| Security Controls Audit | **PASS** | Loopback default (`127.0.0.1`), optional Bearer auth (`EBPF_GNN_API_TOKEN`), `64 KB` body cap (`413`), rate limiting (`429`), `weights_only=True` checkpoint loading, protected K8s namespaces, secret scan clean. |

---

## 2. Automated Test Suite Results (`python -m pytest -v`)

Executed cleanly after all code and test fixes: **`40 passed in 6.71s`** (`0` failed, `0` skipped across 9 modules).

| Test Module | Tests | Result | Scope Covered |
| :--- | :---: | :--- | :--- |
| `tests/test_comprehensive.py` | 11 | PASS | Raw ABI layout, causal chains, window pruning, empty/single graphs, 200-graph collation, benign/attack vectors, MITRE, containment, dashboard API, corpus. |
| `tests/test_dashboard_api.py` | 3 | PASS | Health, metrics, dataset errors, bearer token auth, simulations, alerts, event ingestion. |
| `tests/test_dataset_corpus.py` | 1 | PASS | Deterministic export, JSON-to-tensor parity, train/val/test signature purity. |
| `tests/test_e2e_functional_stress.py` | 5 | PASS | Invalid/unknown GNN features, mitigation retry/isolation/policy behavior, negative/security API checks, E2E wire-to-dashboard flow, 16-thread stress. |
| `tests/test_ebpf_collector.py` | 4 | PASS | C header vs `ctypes` ABI parity, roundtrip/NUL truncation, non-Linux explicit failure, ringbuf reordering. |
| `tests/test_gnn_engine.py` | 3 | PASS | Batch vs single inference parity, checkpoint leakage checks, filename invariance. |
| `tests/test_k8s_mitigation.py` | 4 | PASS | MITRE mapping, mock K8s isolation/eviction/rollback, protected namespace guard, timeout/error handling. |
| `tests/test_pipeline.py` | 5 | PASS | Core DAG, conversion, GNN forward pass, inference latency, MITRE mapping. |
| `tests/test_provenance_dag.py` | 4 | PASS | 7 event types, pruning, ancestry/dedup/missing-parent, slicing/cycle prevention, 250 disjoint graphs. |
| **Total** | **40** | **PASS** | All existing tests + 5 new regression/E2E/stress tests. |

---

## 3. Defects Discovered & Fixed During Active Testing

1. **Multi-Threaded HTTP Burst SYN Backlog Saturation (`dashboard/server.py`)**
   - **Root Cause:** Standard library `ThreadingHTTPServer` inherits `TCPServer.request_queue_size = 5`, causing connection timeouts under 16-thread concurrent HTTP bursts.
   - **Fix:** Subclassed `ConcurrentSocHTTPServer(ThreadingHTTPServer)` with `request_queue_size = 128`, `daemon_threads = True`, and `allow_reuse_address = True`.
   - **Regression Verification:** `test_05_stress_concurrency_and_memory_stability` executed `160` concurrent `POST` requests across `16` worker threads with `0` errors (`519.2 req/sec`).
2. **Windows TCP Reset (`WinError 10053`) on Early HTTP Rejections (`dashboard/server.py`)**
   - **Root Cause:** Returning `401`, `413`, or `429` in `do_POST` without draining incoming request bytes from `self.rfile` caused Windows socket teardown (`RST`) before clients read the JSON error response.
   - **Fix:** Added `_drain_request_body()` prior to writing early rejection responses (while capping oversized reads and avoiding memory exhaustion).
   - **Regression Verification:** `test_03_rest_api_exhaustive_negative_and_security_cases` confirmed clean `401`, `413`, and `429` HTTP JSON responses.
3. **NetworkPolicy Pod Isolation Scope & Transient K8s Retry (`daemon/k8s_mitigation.py`)**
   - **Root Cause:** `QUARANTINE_ISOLATE` applied a namespace-wide empty `podSelector`, risking isolation of unrelated workloads in the same namespace, and lacked transient API retry handling or structured `container_id`/`severity` audit fields.
   - **Fix:** Scoped `NetworkPolicy` creation to `security.antigravity.io/quarantine-pod: <pod_name>` via pod labeling and cleanup on rollback, implemented `_call_with_retry()` (bounded retry for transient exceptions; timeouts not retried), and added `severity` and `container_id` audit fields.
   - **Regression Verification:** `test_02_mitigation_policies_retry_isolation_and_alert_only` verified pod-scoped isolation without affecting unrelated pods, `ALERT_ONLY` non-destructiveness, transient retry recovery, and rollback.
4. **GNN Resilience to Malformed, Negative & Unknown Features (`gnn_engine/dataset.py`, `gnn_engine/inference.py`)**
   - **Root Cause:** Negative numerical fields (`uid`, `gid`, `mnt_ns_id`, `bytes`), non-numeric corrupt strings, or unseen entity/event types could corrupt tensors or throw exceptions during extraction.
   - **Fix:** Added input type casting with safe fallbacks, clamping of negative integers, fallback for unknown entity/event enums, and `np.nan_to_num` / `torch.nan_to_num` guarding before inference.
   - **Regression Verification:** `test_01_gnn_invalid_and_unknown_feature_resilience` verified bounded finite probability outputs across malformed and extreme edge-case graphs.
5. **Missing Interactive Ingestion, Mitigation, Alert Persistence & Rate Limiting in SOC Dashboard (`dashboard/index.html`, `dashboard/server.py`)**
   - **Root Cause:** Dashboard lacked direct interactive controls for `POST /api/events` and `POST /api/mitigate` + Rollback, visible error banners, alert history reload on initial page load, and API rate limiting. Also `POST /api/events` needed `container_id` regex validation and `events_received` / `events_added` / `duplicates_skipped` telemetry counters.
   - **Fix:** Added strict `CONTAINER_ID_RE` (`^[0-9a-f]{12,64}$`), `breakout_score` `[0.0, 1.0]` validation, configurable sliding-window rate limiter (`EBPF_GNN_RATE_LIMIT`), and interactive Live Telemetry Ingestion, Mitigation Controls, Rollback button, `#error-banner`, and load-time `refreshAlerts()` in `dashboard/index.html`.
   - **Regression Verification:** Verified via both `test_03` (`400`/`413`/`429`) and live Chromium testing.

---

## 4. Benchmark & LOAO Reproduction (`logs/benchmark_report.json`)

Executed `python -u main.py benchmark --trials 100` (`seed=2026`, checkpoint `gnn_engine/weights/ebpf_gnn_best.pt`, threshold `0.7`):
- **Trial Accounting:** `5` attack vectors (`dirty_pipe`, `runc_breakout`, `cap_sys_admin`, `docker_sock`, `ptrace_inject`) x `100` = `500` attack trials; `3` benign workloads (`nginx`, `redis`, `ci_cd`) x `100` = `300` benign trials; **Total: `800` trials**.
- **Classification Results (Synthetic):** `TP = 500`, `FP = 0`, `TN = 300`, `FN = 0` -> Detection Rate `100.00%`, Precision `100.00%`, F1 `1.0000`, FAR `0.00%`.
- **Latency & Memory:** Inference Mean `1.982 ms`, P50 `1.956 ms`, **P95 `2.683 ms`** (`< 5 ms` target), P99 `3.392 ms`; Mitigation Mean `1.412 ms` (`P95 1.920 ms`, mode `simulation_dry_run`). Throughput `504.59 subgraphs/sec` (E2E `284.21/sec`). RSS `314.99 MB`, `tracemalloc` peak `0.020 MB`.
- **5-Fold LOAO Evaluation (Synthetic):** Every held-out family (`cap_sys_admin`, `dirty_pipe`, `docker_sock`, `ptrace_inject`, `runc_breakout`) evaluated on `50` attack + `134` benign graphs achieved `TP=50, FP=0, TN=134, FN=0`, `1.0000` Accuracy/Precision/Recall/F1/ROC-AUC, and `0.00%` FAR.

---

## 5. Performance & Stress Test Telemetry (`logs/functional_test_results.json`)

Recorded live by `test_05_stress_concurrency_and_memory_stability` (exact timings vary slightly per `pytest` execution):
- **Continuous DAG Stream Inference (`200` subgraphs):** Mean `0.769 ms`, P95 `0.930 ms`.
- **Large Event Batch (`500` events):** `31.674 ms` total ingestion and extraction.
- **16-Thread Concurrent API Stress (`160` POST requests):** `0` HTTP/socket errors, Mean `29.114 ms`, P95 `47.907 ms`, P99 `49.063 ms`, Sustained API Throughput `519.2 req/sec`.
- **Memory & CPU Overhead:** `rss_start_mb = 238.09 MB`, `rss_end_mb = 239.91 MB` (`+1.82 MB` delta across sustained stress), `process_cpu_percent = 105.7%`.

---

## 6. Real Browser SOC Dashboard Verification

Verified in live headless Chromium against `http://127.0.0.1:8080/` (`visited_origins: http://127.0.0.1:8080`, `blocked_origins: none`):
- **Console & Assets:** `0` JavaScript console errors, `0` failed network/asset requests, `19/19` visible Lucide SVG icons rendered with non-zero geometry.
- **Responsive Layout & Overflow:**
  - Desktop (`1440x900`): `0` horizontal overflow (`scrollWidth 1424.8 <= 1440`).
  - Mobile (`375x812`): `0` horizontal overflow (`scrollWidth 360 <= 375`).
- **Functional Flows Tested in UI:** All 8 scenario simulation buttons (`Nginx`, `Redis`, `CI/CD Build`, `Dirty Pipe`, `runc Leak`, `CAP_SYS_ADMIN`, `Docker Sock`, `ptrace T1055`), Live Event Ingestion (`browser-e2e-pod` -> `ESCAPED!` / `T1611`), Invalid Payload Error Banner (`BAD_POD!` -> HTTP `400` -> Dismiss), Manual Mitigation (`QUARANTINE_ISOLATE`) + `Rollback Quarantine`, and alert audit table persistence across full page reload.

| Desktop Verification (`1440x900`) | Mobile Verification (`375x812`) |
| :---: | :---: |
| ![Desktop SOC Dashboard](assets/soc_dashboard_desktop.png) | ![Mobile SOC Dashboard](assets/soc_dashboard_mobile.png) |

---

## 7. Security & Reliability Findings

- **Network & Auth Controls:** Dashboard defaults to `127.0.0.1` loopback binding. When `EBPF_GNN_API_TOKEN` is set, state-changing routes require `Authorization: Bearer <token>` (timing-safe comparison); unauthenticated/wrong tokens return `401` with CORS preflight (`OPTIONS`) intact.
- **Input & Resource Hardening:** Request bodies exceeding `65,536` bytes return `413`; malformed JSON, invalid pod/namespace DNS labels, invalid `container_id` hex strings, out-of-range scores, and unknown event types return `400`; bursts exceeding rate limit return `429`.
- **Deserialization Safety:** PyTorch checkpoints load with `weights_only=True`.
- **Known Limitations:**
  1. **Windows Development Host Blockers:** Live Linux CO-RE kernel compilation/loading (`probes.bpf.c`) and live Kubernetes cluster testing (`kind`/`minikube`) remain `BLOCKED` on Windows and must be executed on Linux >=5.8 with BTF enabled and an active K8s cluster before production deployment.
  2. **Synthetic Separability:** Reported `100.00%` classification accuracy and `0.00%` FAR reflect synthetic provenance patterns where escape indicators (`CAP_SYS_ADMIN`, `is_host_ns`, sensitive socket/proc paths) do not overlap with benign workloads; real-world zero-day telemetry may exhibit noisier distributions and lower recall/precision.
  3. **Unauthenticated Local Default:** For ease of local academic demonstration, auth is opt-in via `EBPF_GNN_API_TOKEN`; any shared/non-loopback deployment must set `EBPF_GNN_API_TOKEN` and TLS termination.
