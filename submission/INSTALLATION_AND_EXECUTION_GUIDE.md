# Installation and Execution Guide — `eBPF-GNN`

**Repository URL:** `https://github.com/sajeevnetworksolutions-lgtm/ebpf-gnn-container-escape`  
**Verified Commit Baseline:** `f78003e50b13dd5ffda9fa4ec0ebfeb23d25d0a2` (`c3c4bf4` codebase)

---

## 1. Prerequisites
- **Python:** `3.10+` (verified on Python `3.11.2`, Windows 11)
- **Core Python Packages:** Listed in [requirements.txt](../requirements.txt) (`torch`, `networkx`, `numpy`, `scikit-learn`, `psutil`, `tabulate`, `tqdm`, `pytest`)
- **Optional (Live Linux eBPF Mode Only):** Linux kernel `>= 5.8` with BTF (`/sys/kernel/btf/vmlinux`), `clang`, `llvm`, `libbpf-dev`, `libelf-dev`, `bpftool`, and root/`CAP_BPF` privileges.

---

## 2. Fresh-Clone Quick Start (Windows / Cross-Platform Demo & Evaluation)

```bash
# 1. Clone the repository cleanly
git clone https://github.com/sajeevnetworksolutions-lgtm/ebpf-gnn-container-escape.git
cd ebpf-gnn-container-escape

# 2. Install Python dependencies (recommended inside a virtual environment)
pip install -r requirements.txt

# 3. Run complete automated unit, integration, API, and stress tests (41 tests)
python -m pytest -v

# 4. Run streaming synthetic detection & dry-run containment demo (works from any CWD)
python -u main.py demo

# 5. Launch the Light Mode Web SOC Dashboard (http://127.0.0.1:8080/)
python -u main.py dashboard --host 127.0.0.1 --port 8080
```

> **Note:** `BreakoutInferenceEngine` automatically resolves `gnn_engine/weights/ebpf_gnn_best.pt` relative to the cloned repository root, even if executed from outside the project folder.

---

## 3. Reproducing Dataset & Model Training Deterministically

```bash
# Regenerate static 400-graph benchmark corpus (JSON + .pt, seed=42)
python daemon/dataset_corpus.py

# Retrain 3-layer Edge-Conditioned GraphSAGE model (1,800 graphs, seed=42, 30 epochs)
python -u main.py train --epochs 30 --seed 42

# Run full 800-trial statistical benchmark + 5-fold Leave-One-Attack-Out evaluation
python -u main.py benchmark --trials 100
```

Results are written to `logs/benchmark_report.json` and `logs/functional_test_results.json`.

---

## 4. Hardening Environment Variables (Optional Security Configuration)

```bash
# Enable Bearer token authentication on POST /api/events and POST /api/mitigate
set EBPF_GNN_API_TOKEN=your-strong-secret-token   # Windows cmd
export EBPF_GNN_API_TOKEN="your-strong-secret-token"  # Linux bash

# Override sliding-window rate limit (requests per 10s window, default 1000)
export EBPF_GNN_RATE_LIMIT=120
```

---

## 5. Linux Kernel eBPF & Kubernetes Cluster Deployment Procedure *(Requires Linux >= 5.8 + Kind/Minikube)*

```bash
# Build CO-RE eBPF probes & libbpf shared shim
sudo apt-get update && sudo apt-get install -y clang llvm libbpf-dev libelf-dev linux-tools-common bpftool
make -C ebpf

# Run live kernel telemetry collector (fails explicitly on unsupported kernels/OS)
sudo python3 main.py collect

# Optional local Kubernetes deployment test with kind
kind create cluster --name ebpf-gnn-lab
docker build -t antigravity/ebpf-gnn:v1 .
kind load docker-image antigravity/ebpf-gnn:v1 --name ebpf-gnn-lab
kubectl apply -f k8s/rbac.yaml -f k8s/quarantine-networkpolicy.yaml -f k8s/daemonset.yaml
```
