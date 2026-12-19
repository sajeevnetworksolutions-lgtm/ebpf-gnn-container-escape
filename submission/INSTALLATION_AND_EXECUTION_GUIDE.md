# Installation, Setup, Execution & Troubleshooting Guide — `eBPF-GNN`

**Repository URL:** `https://github.com/sajeevnetworksolutions-lgtm/ebpf-gnn-container-escape`  
**Verified Commit Baseline:** `2d77bdace65a593015d150ac8c1257e7c24d0c0a` (`main`)

---

## 1. System Prerequisites
- **Python:** `3.10+` (verified on Windows 11, Python `3.11.2`)
- **Required Python Packages:** Defined in [requirements.txt](../requirements.txt) (`torch`, `networkx`, `numpy`, `scikit-learn`, `psutil`, `tabulate`, `tqdm`, `pytest`).
- **Optional (Live Linux Kernel eBPF & Live Kubernetes Only):** Ubuntu 22.04/24.04 (`Linux >= 5.8` with `/sys/kernel/btf/vmlinux`), `clang`, `llvm`, `libbpf-dev`, `libelf-dev`, `bpftool`, root/`CAP_BPF`, plus `docker` / `kind` / `kubectl`.

---

## 2. Fresh-Clone Installation & Execution (Windows / Cross-Platform)

```bash
# 1. Clone clean repository
git clone https://github.com/sajeevnetworksolutions-lgtm/ebpf-gnn-container-escape.git
cd ebpf-gnn-container-escape

# 2. Install dependencies (virtual environment recommended)
pip install -r requirements.txt

# 3. Verify all 41 automated unit, integration, API & stress tests
python -m pytest -v

# 4. Run CLI synthetic container escape & dry-run containment demo (CWD-independent)
python -u main.py demo

# 5. Launch the Light Mode SOC Dashboard & REST API (http://127.0.0.1:8080/)
python -u main.py dashboard --host 127.0.0.1 --port 8080
```

---

## 3. Reproducing Dataset Corpus, Training & Benchmarks

```bash
# Regenerate 400-graph static benchmark corpus (seed=42 -> data/provenance_corpus.json + .pt)
python daemon/dataset_corpus.py

# Retrain 3-layer Edge-Conditioned GraphSAGE (1,800 synthetic graphs, seed=42, 30 epochs)
python -u main.py train --epochs 30 --seed 42

# Execute 800-trial empirical benchmark + 5-fold Leave-One-Attack-Out evaluation
python -u main.py benchmark --trials 100
```

Outputs update `logs/benchmark_report.json` and `logs/functional_test_results.json`.

---

## 4. Security Environment Variables

```bash
# Require Authorization: Bearer <token> on POST /api/events and POST /api/mitigate
set EBPF_GNN_API_TOKEN=change-this-secret       # Windows cmd
export EBPF_GNN_API_TOKEN="change-this-secret"  # Linux bash

# Tune per-IP sliding-window rate limit (requests per 10s, default 1000)
export EBPF_GNN_RATE_LIMIT=120
```

---

## 5. Linux Kernel eBPF & Kind Cluster Execution *(Requires Linux >= 5.8 BTF)*

```bash
sudo apt-get update && sudo apt-get install -y clang llvm libbpf-dev libelf-dev linux-tools-common bpftool
make -C ebpf
sudo python3 main.py collect

# Local kind Kubernetes verification
kind create cluster --name ebpf-gnn-lab
docker build -t antigravity/ebpf-gnn:v1 .
kind load docker-image antigravity/ebpf-gnn:v1 --name ebpf-gnn-lab
kubectl apply -f k8s/rbac.yaml -f k8s/quarantine-networkpolicy.yaml -f k8s/daemonset.yaml
```

---

## 6. Troubleshooting Guide

| Symptom / Error | Root Cause | Resolution |
| :--- | :--- | :--- |
| **`KernelTelemetryUnavailableError` when running `main.py collect`** | Expected safety check on Windows or kernels lacking `/sys/kernel/btf/vmlinux`, root/`CAP_BPF`, or compiled `probes.bpf.o`. | Use `main.py demo` / `main.py dashboard` on Windows, or compile `make -C ebpf` and run `sudo python3 main.py collect` on Linux `>= 5.8` BTF. |
| **Buttons unresponsive / `API: UNREACHABLE` banner in browser** | Backend Python process (`main.py dashboard`) is not running or bound to another port. | Start `python -u main.py dashboard --host 127.0.0.1 --port 8080` and refresh browser. |
| **`OSError: [WinError 10048]` port `8080` already in use** | Another dashboard instance or local service occupies port `8080`. | Run on another port (`python -u main.py dashboard --port 8081`) or terminate the prior process. |
| **`HTTP 401 Unauthorized` on `POST /api/events` or `/api/mitigate`** | `EBPF_GNN_API_TOKEN` is set in environment without sending `Authorization: Bearer <token>`. | Supply the configured Bearer header or unset `EBPF_GNN_API_TOKEN` for local single-user demos. |
| **`HTTP 429 Rate limit exceeded`** | Rapid automated bursts exceeded `EBPF_GNN_RATE_LIMIT` within the `10s` sliding window. | Wait `10` seconds or raise `EBPF_GNN_RATE_LIMIT` before load testing. |
| **`HTTP 413 Payload Too Large`** | `POST` body exceeded `1 MiB` (`1,048,576` bytes) or batch exceeded `500` events. | Split large telemetry streams into batches of `<= 500` events. |
| **Vis.js CDN unreachable in offline room** | No internet access in exam hall to load `unpkg.com/vis-network`. | The Light Mode SOC dashboard automatically activates its **built-in SVG fallback renderer** (`#svg-fallback`), retaining full node inspection & color legends offline. |
| **Running scripts from another working directory fails?** | Already fixed in `2d77bda` (`resolve_checkpoint_path()` anchors relative to `REPO_ROOT`). | Ensure commit `c3c4bf4` / `2d77bda` or newer is checked out. |
