# System Limitations, Verification Boundaries & Future Work

## 1. Transparent Status Boundary Table (`2d77bda`)

| Component | Academic Verification Status | Exact Reason & Scope |
| :--- | :--- | :--- |
| **eBPF C Probes & CO-RE Source** (`ebpf/probes.bpf.c`, `probes.h`, `collector_shim.c`) | **Implemented / Live Execution BLOCKED** | C header alignment (`224` bytes) and `ctypes` decoder verified via automated tests; compiling/attaching `probes.bpf.c` on live kernel requires Linux `>= 5.8` with BTF, `clang`, `libbpf`, and root/`CAP_BPF` (unavailable on Windows 11 test host). |
| **Provenance DAG Engine** (`daemon/provenance_dag.py`) | **Independently Verified (`PASS`)** | Verified all 7 syscall types, dedup, missing parents, cycle prevention, slicing, pruning, and `250` disjoint graph handling. |
| **GraphSAGE Model & Inference** (`gnn_engine/`) | **Independently Verified (`PASS`)** | Reproducible training (`38,529` params, `0.0` weight diff vs committed), CWD-independent `weights_only=True` load, sub-5 ms CPU latency, sanitization against NaN/unknown inputs. |
| **Benchmark & LOAO Evaluation** (`benchmark.py`, `data/`) | **Simulation-Tested (`SIMULATED`)** | Evaluated over `800` trials (`500` attack + `300` benign) and `5` LOAO folds using deterministic synthetic telemetry (`synthetic_simulator`). |
| **Kubernetes Containment Engine** (`daemon/k8s_mitigation.py`, `k8s/*.yaml`) | **Simulation-Tested / Live Cluster BLOCKED** | Policies, protected-namespace blocks, pod-scoped `NetworkPolicy` isolation, retries, rollback, and audit logs verified via `simulation_dry_run` and injected mocks (`test_k8s_mitigation.py`). Real `kind`/Minikube cluster not present on host. |
| **Light Mode REST API & SOC Dashboard** (`dashboard/`) | **Browser & API Verified (`PASS`)** | All 8 presets, custom `eBPF-GNN` logo, Node Inspector, Edge Timeline, SVG offline DAG fallback, `POST /api/events`, `POST /api/mitigate` + rollback, MITRE filters, reload, Desktop/Tablet/Mobile, and `519.2 req/sec` 16-thread stress verified in Light Mode (`#f8fafc`). |

---

## 2. Technical Limitations Identified

1. **Synthetic Data Separability (`telemetry_generator.py` vs. Production Clusters):**
   Synthetic attack families cleanly trigger combinations of `is_host_ns`, `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, or sensitive OS boundary paths that never occur in the 3 synthetic benign workloads (Nginx, Redis, CI/CD). Real clusters run legitimate privileged agents (CSI drivers, kube-proxy, Falco, monitoring exporters) that require labeled negative examples from real Linux telemetry to avoid elevated false positives.
2. **Leaf Path Truncation in `kprobe/vfs_write` (`ebpf/probes.bpf.c`):**
   Currently captures the leaf `dentry->d_name` rather than walking `d_parent` upward to construct canonical full paths (e.g., `/etc/passwd` vs `/tmp/passwd`). Full dentry parent traversal or `lsm/file_open` hooks are needed in Linux production hardening.
3. **Host-Dependent Runtime Overhead Measurement:**
   The synopsis's `< 2.0%` in-kernel CPU overhead target reflects cited eBPF literature (Pacheco et al., 2022) and could not be measured inside the Windows host kernel.
4. **Loopback Opt-In Auth & Vis.js CDN:**
   Authentication (`EBPF_GNN_API_TOKEN`) defaults to disabled on `127.0.0.1` for local academic evaluation; non-loopback deployments must configure `EBPF_GNN_API_TOKEN` + HTTPS reverse proxy. While Tailwind/Lucide dependencies were eliminated and a built-in interactive SVG DAG fallback activates offline, `vis-network.min.js` should be locally vendored for air-gapped networks requiring full physics canvas rendering.
5. **Broad `ClusterRole` Scope (`k8s/rbac.yaml`):**
   Default RBAC scopes `pods` and `networkpolicies` verbs cluster-wide; enterprise production deployments should narrow to namespace-scoped `Role` bindings where multi-tenancy allows.

---

## 3. Concrete Future Enhancements Roadmap

1. **Linux Kernel `>= 5.8` & `kind` Integration Validation:** Compile `make -C ebpf` on Ubuntu 22.04/24.04 (`BTF` enabled), attach `probes.bpf.c`, measure actual `pidstat`/ring-buffer CPU overhead under high-RPS workloads, and deploy `k8s/*.yaml` into a local `kind` cluster to verify live pod eviction and `NetworkPolicy` enforcement.
2. **Full Path Resolution in Kernel Space:** Extend `ebpf/probes.bpf.c` using `bpf_d_path()` (on `lsm/file_open` or `fentry` hooks in kernel `>= 5.10`) to capture full canonical VFS paths cleanly without verifier complexity.
3. **Adversarial & Privileged-Benign Corpus Expansion:** Incorporate real `ebpf_kernel` recordings of privileged system DaemonSets and benign `nsenter`/debugging operations to harden GraphSAGE precision in noisy multi-tenant nodes.
4. **Temporal Attention & Online Continual Calibration:** Evaluate Temporal Graph Networks (TGN) and temperature-scaled threshold tuning on slow-burn multi-stage APT escape sequences.
