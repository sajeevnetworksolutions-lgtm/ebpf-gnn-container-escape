# Testing & Verification Evidence Summary — `eBPF-GNN`

**Verified Repository Commit:** `2d77bdace65a593015d150ac8c1257e7c24d0c0a`

This document consolidates the verified empirical test evidence generated across five complementary validation reports in `docs/`:

1. [VALIDATION_REPORT.md](../docs/VALIDATION_REPORT.md) — Trial accounting reconciliation (`400` corpus graphs vs `800` benchmark trials vs `1,800` training graphs), anti-leakage verification, and initial benchmark verification.
2. [FINAL_INDEPENDENT_AUDIT.md](../docs/FINAL_INDEPENDENT_AUDIT.md) — Bit-for-bit weight reproducibility (`max_diff = 0.0` vs committed weights at `seed=42`) and SHA-256 dataset corpus parity (`13F371288A2CE5BF4D87851BBC833230C0738474596BDB662DEB48575B651A03`).
3. [COMPLETE_SYSTEM_TEST_REPORT.md](../docs/COMPLETE_SYSTEM_TEST_REPORT.md) — Full-stack stress test (`160` concurrent HTTP requests across `16` threads, `0` errors, `519.2 req/sec`, `+1.82 MB` RSS delta), mitigation retry/isolation policies, and API hardening verification.
4. [DASHBOARD_FUNCTIONAL_VERIFICATION.md](../docs/DASHBOARD_FUNCTIONAL_VERIFICATION.md) — Exhaustive API negative/security cases (`400`/`401`/`413`/`429`), `uid=0` non-escape verification, and isolated fresh-clone verification (`main.py demo` outside repo CWD + `pytest -v`).
5. [DASHBOARD_REDESIGN_REPORT.md](../docs/DASHBOARD_REDESIGN_REPORT.md) — Redesigned Light Mode Only SOC + custom logo verification in live Chromium across Desktop (`1440x900`), Tablet (`768x1024`), and Mobile (`375x812`), confirming all 8 buttons, DAG zoom/fit/clear & Node Inspector, MITRE/search filters, custom `/api/events`, and 4 containment policies.

---

## Key Verified Quantitative Metrics

| Verification Suite | Scope | Measured Result | Mode / Caveat |
| :--- | :--- | :--- | :--- |
| **Automated Pytest Suite** (`2d77bda`) | All `9` test modules (`tests/*.py`) | **`41 passed`** (`0` failed, `0` skipped) | Re-verified after all redesign edits; K8s tests use mocks/dry-run; non-Linux test verifies explicit fail |
| **Empirical Benchmark (`seed=2026`)** | `500` attack + `300` benign = `800` trials | `TP=500, FP=0, TN=300, FN=0`; Detection `100.00%`, FAR `0.00%` | Synthetic simulator (`synthetic_simulator`) |
| **Inference Latency & Throughput** | CPU single-thread streaming | Mean `1.982 ms`, P50 `1.956 ms`, **P95 `2.683 ms`**, P99 `3.392 ms`, `504.59 subgraphs/sec` | `< 5.0 ms` target met on CPU |
| **5-Fold LOAO Generalization** | Hold out each of 5 attack families | `1.0000` Accuracy, Precision, Recall, F1, ROC-AUC across all 5 folds | Synthetic LOAO transfer; reflects clean synthetic separability |
| **16-Thread API Stress (`test_05`)** | `160` concurrent REST requests | `0` errors, Mean `29.114 ms`, P95 `47.907 ms`, **`519.2 req/sec`**, `+1.82 MB` RSS | Live `ConcurrentSocHTTPServer` |
| **Light Mode SOC Browser QA** | Desktop `1440x900`, Tablet `768x1024`, Mobile `375x812` | `0` console errors, `0` unintended HTTP errors, `0` page overflow, custom `eBPF-GNN` SVG logo (`38x38`), all 8 presets + Node Inspector + filters + 4 policies **PASS** | Verified in live Chromium; simulation badges accurately shown |
| **Live Linux eBPF & Live K8s Cluster** | `probes.bpf.c` kernel ringbuf & live cluster | **BLOCKED on Windows 11 host** | Requires Ubuntu/Linux `>= 5.8` BTF + `kind`/Minikube |
