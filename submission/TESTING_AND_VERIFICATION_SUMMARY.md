# Testing & Verification Evidence Summary — `eBPF-GNN`

This document consolidates the verified empirical test evidence generated across four complementary audit reports in `docs/`:

1. [VALIDATION_REPORT.md](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/docs/VALIDATION_REPORT.md) — Trial accounting reconciliation (`400` corpus graphs vs `800` benchmark trials vs `1,800` training graphs), anti-leakage verification, and initial benchmark verification.
2. [FINAL_INDEPENDENT_AUDIT.md](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/docs/FINAL_INDEPENDENT_AUDIT.md) — Bit-for-bit weight reproducibility (`max_diff = 0.0` vs committed weights at `seed=42`) and SHA-256 dataset corpus parity (`13F371288A2CE5BF4D87851BBC833230C0738474596BDB662DEB48575B651A03`).
3. [COMPLETE_SYSTEM_TEST_REPORT.md](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/docs/COMPLETE_SYSTEM_TEST_REPORT.md) — Full-stack stress test (`160` concurrent HTTP requests across `16` threads, `0` errors, `519.2 req/sec`, `+1.82 MB` RSS delta), mitigation retry/isolation policies, and API hardening verification.
4. [DASHBOARD_FUNCTIONAL_VERIFICATION.md](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/docs/DASHBOARD_FUNCTIONAL_VERIFICATION.md) — Live Chromium browser testing (`http://127.0.0.1:8080/`) across all 8 preset buttons, custom `POST /api/events` ingestion, `POST /api/mitigate` policies, mobile `375x812` layout, reload persistence, and fresh-clone `c3c4bf4` testing.

---

## Key Verified Quantitative Metrics

| Verification Suite | Scope | Measured Result | Mode / Caveat |
| :--- | :--- | :--- | :--- |
| **Fresh-Clone Automated Pytest** (`c3c4bf4`) | All `9` test files (`tests/*.py`) | **`41 passed in 12.46s`** (`0` failed, `0` skipped) | Executed in clean isolated clone; K8s tests use mocks/dry-run; non-Linux test verifies explicit `KernelTelemetryUnavailableError` |
| **Empirical Benchmark (`seed=2026`)** | `500` attack + `300` benign = `800` trials | `TP=500, FP=0, TN=300, FN=0`; Detection `100.00%`, FAR `0.00%` | Synthetic simulator (`synthetic_simulator`) |
| **Inference Latency & Throughput** | CPU single-thread streaming | Mean `1.982 ms`, P50 `1.956 ms`, **P95 `2.683 ms`**, P99 `3.392 ms`, `504.59 subgraphs/sec` | Targets `< 5.0 ms` threshold met on CPU |
| **5-Fold LOAO Generalization** | Hold out each of 5 attack families | `1.0000` Accuracy, Precision, Recall, F1, ROC-AUC across all 5 folds | Synthetic LOAO transfer; reflects clean synthetic separability |
| **16-Thread API Stress (`test_05`)** | `160` concurrent REST requests | `0` errors, Mean `29.114 ms`, P95 `47.907 ms`, **`519.2 req/sec`**, `+1.82 MB` RSS | Live `ConcurrentSocHTTPServer` |
| **Live Browser QA (`1440x900` & `375x812`)** | All 8 buttons + custom ingest + mitigation | `0` console errors, `0` asset errors, `0` mobile overflow, all UI assertions **PASS** | Verified in headless Chromium; simulation badges accurately shown |
| **Live Linux eBPF & Live K8s Cluster** | `probes.bpf.c` kernel ringbuf & live cluster | **BLOCKED on Windows 11 host** | Requires Ubuntu/Linux `>= 5.8` BTF + `kind`/Minikube |
