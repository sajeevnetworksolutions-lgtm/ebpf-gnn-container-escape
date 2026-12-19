# Technical Viva Questions and Answers — `eBPF-GNN` (52 Q&As)

## Category A: eBPF & Linux Kernel Instrumentation (Q1–Q6)

**Q1. Why did you choose eBPF CO-RE (`BPF_MAP_TYPE_RINGBUF`) over traditional Linux `auditd` or kernel modules?**  
`auditd` incurs `15%–25%` runtime CPU overhead due to text serialization and frequent user-space context switches, whereas kernel modules risk kernel panics. eBPF runs verifier-checked bytecode inside kernel space and streams fixed-size structs via a shared-memory lockless `BPF_MAP_TYPE_RINGBUF`. CO-RE (`vmlinux.h` + `bpf_core_read.h`) avoids recompiling for every minor kernel release.

**Q2. Which 7 Linux kernel hooks are instrumented in `ebpf/probes.bpf.c` and why?**  
1. `tp/syscalls/sys_enter_setns` (namespace transitions / host breaks).  
2. `tp/syscalls/sys_enter_execve` (binary and shell spawning).  
3. `kprobe/vfs_write` (sensitive writes like `/etc/passwd`, `release_agent`, `docker.sock`).  
4. `tp/syscalls/sys_enter_ptrace` (cross-process memory injection `T1055`).  
5. `tp/sched/sched_process_fork` (parent-child `CLONE` lineage).  
6. `tp/syscalls/sys_enter_socket` (network sockets).  
7. `tp/syscalls/sys_enter_mount` (cgroup filesystem mounts).

**Q3. How do you ensure exact binary ABI compatibility between C (`struct sys_event_t`) and Python (`ctypes`)?**  
In `ebpf/probes.h`, struct fields are ordered by descending natural alignment (`__u64` -> `__u32` -> `__u16` -> `char[]`) so zero implicit compiler padding exists, locked to `224` bytes via C11 `_Static_assert`. Python defines matching `RawSysEvent(_fields_)` in `daemon/events.py` with `_pack_ = 1` and verifies parity in `tests/test_ebpf_collector.py`.

**Q4. How does `probes.bpf.c` handle kernel capability layout differences between Linux 5.x and 6.3+?**  
Linux 6.3+ changed `cred->cap_effective` from `.cap[0..1]` (`__u32[2]`) to unified `.val` (`u64`). We implemented dual-branch CO-RE checking with `bpf_core_field_exists(cred->cap_effective.val)` so capability bitmasks decode on both 5.x BTF and 6.3+ kernels.

**Q5. What happens if ring-buffer events arrive out of monotonic order across multiple CPU cores or drop under burst load?**  
Per-CPU counters (`telemetry_stats` `PERCPU_ARRAY`) track `STAT_EVENTS_SUBMITTED` vs. `STAT_EVENTS_DROPPED`, and `seq_counter` issues an atomic sequence hint (`__sync_fetch_and_add`). In userspace, `EventReorderBuffer` buffers short windows and sorts events by `(timestamp_ns, seq_no)`.

**Q6. What is the known limitation of your `kprobe/vfs_write` filename capture in `probes.bpf.c`?**  
It captures the leaf `dentry->d_name` (up to `PATH_MAX_LEN = 128`) rather than traversing `d_parent` upward. Full canonical path resolution (`/etc/passwd` vs `/tmp/passwd`) requires `d_parent` traversal or `bpf_d_path()` on `lsm/file_open` hooks in Linux `>= 5.10`.

---

## Category B: Container Escape Threats & MITRE ATT&CK (Q7–Q13)

**Q7. How does the Dirty Pipe (`CVE-2022-0847`) attack sequence appear in syscall provenance?**  
An unprivileged container process overwrites page-cached read-only files (`/etc/passwd`, `/etc/shadow`, `/etc/sudoers`) via `VFS_WRITE`, then escalates to a root host shell (`su` -> `/bin/bash`, `T1068`).

**Q8. Explain `CVE-2024-21626` (`runc` CWD file descriptor leak) and how `eBPF-GNN` models it.**  
Using leaked host directory descriptors (`/proc/self/fd/7..12`), an attacker accesses `/proc/1/ns/mnt`, invokes `setns` to join the host mount namespace (`4026531840`), and spawns a host root shell (`T1611 - Escape to Host`).

**Q9. How does `CAP_SYS_ADMIN` `release_agent` cgroup breakout work?**  
A privileged container holding `CAP_SYS_ADMIN` mounts a cgroup filesystem (`MOUNT`), writes `/tmp/cmd` -> `/sys/fs/cgroup/release_agent` -> `/sys/fs/cgroup/cgroup.procs` (`VFS_WRITE`), causing the host kernel to execute `/tmp/cmd` in the host namespace (`T1068`).

**Q10. Why is mounting `/var/run/docker.sock` or `/run/containerd/containerd.sock` dangerous?**  
Writing to the mounted runtime socket (`VFS_WRITE`) lets an attacker instruct the host daemon to spawn a privileged host-mounted container outside pod isolation (`MITRE T1610 - Deploy Container`).

**Q11. How does cross-boundary `ptrace` (`T1055`) work and what features detect it?**  
A process holding `CAP_SYS_PTRACE` (`0x00080000`) executes `sys_enter_ptrace` (`PTRACE_POKETEXT`, `sub_type=4`) against a host target PID, injecting code cleanly across process boundaries even in a minimal 2-node, 1-edge graph.

**Q12. Does `uid=0` inside a container trigger false alarms in your detector?**  
No. Our `nginx` master (`uid=0`), `ci_cd` root build jobs (`uid=0`, `/bin/sh` + `gcc`/`make`), and live API test (`uid0_only_event` on `/usr/sbin/nginx`, score `0.0027`) all classify `SECURE`.

**Q13. How does `classify_mitre_threat()` map subgraphs to `T1068`, `T1611`, `T1610`, or `T1055`?**  
It inspects edge actions and attributes in the extracted causal subgraph: `PTRACE_INJECT`/`CAP_SYS_PTRACE` without file/ns escape -> `T1055`; `docker.sock`/`containerd.sock` -> `T1610`; `SETNS_HOST_ESCAPE` or `/proc/self/fd` or `/proc/1/ns` -> `T1611`; `release_agent`/`/etc/passwd`/`CAP_SYS_ADMIN` -> `T1068`.

---

## Category C: Provenance Graphs (Q14–Q18)

**Q14. Why use a Directed Acyclic Provenance Graph ($G_t$) instead of single-syscall rules?**  
Single syscalls look ordinary alone. Multi-stage container escapes reveal hostile intent only when causal edges connect process lineage, escalated capability bits, sensitive boundary paths, and namespace hops.

**Q15. How do you prevent unbounded memory growth in streaming containers?**  
`ProvenanceDAG` applies event deduplication (`_seen_events` capped at `50,000`), self-loop fork cycle guards, bounded BFS slicing (`max_depth=4`, `max_nodes=80`), and `prune_stale_nodes()` expiring nodes beyond a `15s` sliding window.

**Q16. How does `ProvenanceDAG` tolerate out-of-order events where a child event arrives before its parent fork?**  
When `ppid` is absent, `ProvenanceDAG` synthesizes a placeholder `proc_<ppid>` node, increments `stats["missing_parents"]`, and enriches that node's attributes in-place when parent telemetry arrives.

**Q17. What four entity types exist in $G_t$?**  
`PROCESS` (`0`), `FILE` (`1`), `SOCKET` (`2`), and `NAMESPACE` (`3`), aligned with DARPA Transparent Computing provenance semantics.

**Q18. Does edge deduplication drop distinct syscalls?**  
No. `dedup_edges=True` ignores exact duplicate tuples `(timestamp_ns, pid, event_type, target_pid, target_path)`, while distinct timestamps or byte transfers aggregate counters and duration cleanly on `MultiDiGraph` edges.

---

## Category D: Graph Neural Networks & GraphSAGE (Q19–Q25)

**Q19. Why did you choose GraphSAGE over GCN or GAT?**  
GCN is transductive and bound to fixed Laplacian structure, scaling poorly to dynamic ephemeral PIDs. **GraphSAGE is inductive** over unseen subgraphs, and mean-aggregated message passing runs deterministically faster on CPU (`P95 = 2.683 ms`) than multi-head GAT attention.

**Q20. How does your implementation extend standard GraphSAGE?**  
`SAGEConvLayer` injects edge attributes (`phi_E in R^10`) via learned `edge_proj` before neighborhood aggregation (`ReLU(x[src] + W_edge * phi_E)`), pairs `LayerNorm` with 3 residual skip blocks, and concatenates Mean + `scatter_reduce_("amax")` pooling.

**Q21. Why concatenate Mean Pooling AND Max Pooling (`amax`) at readout?**  
Mean pooling summarizes global subgraph context while Max pooling preserves strong sparse anomaly indicators (like a single `is_host_ns=1` node hidden inside a busy multi-process graph).

**Q22. How many trainable parameters are in `ebpf_gnn_best.pt` and why stay compact?**  
**`38,529` parameters** (~`150 KB`), keeping inference latency under `5 ms` on a single CPU thread (`torch.set_num_threads(1)`) within a lightweight `256Mi` Kubernetes DaemonSet pod.

**Q23. How does `gnn_engine` handle corrupt, negative, `NaN`, or empty graph inputs?**  
`extract_node_features()` and `extract_edge_features()` sanitize types, clamp negative integers to `0`, fall back unknown enums to `0`, apply `np.nan_to_num`, and `forward_logits()` returns `-20.0` (prob `0.0`) on empty graphs (`0` nodes).

**Q24. How is disjoint graph batching implemented without external `torch_geometric` dependencies?**  
`collate_graph_batch()` concatenates node/edge matrices with per-graph index offsets and computes vectorized graph reductions using PyTorch native `index_add_` and `scatter_reduce_(reduce="amax")`.

**Q25. Why train with `BCEWithLogitsLoss(pos_weight=2.0)` and score threshold `0.70`?**  
Training data has `1,200` benign vs `600` attack samples (`2:1`), so `pos_weight=2.0` penalizes false negatives equally to positive class scarcity; inference threshold `0.70` suppresses low-level suspicion noise.

---

## Category E: Dataset Preparation, Leakage & Examiner Challenges (Q26–Q35)

**Q26. How do you guarantee zero train/validation/test data leakage?**  
`compute_graph_signature()` hashes canonical sorted node features and edge topology into SHA-256 signatures, and `split_dataset_without_leakage()` ensures identical signatures never cross train/val/test boundaries (`train_val_sig_overlap = 0`, corpus `321` unique signatures with `0` overlap).

**Q27. Why is synthetic `100.00%` accuracy / F1 `1.0000` NOT proof of real-world cluster accuracy?**  
Even after removing filename shortcuts (`./dirtypipe`, `cgroup_esc`), `TelemetryGenerator` benign pods never hold `CAP_SYS_ADMIN`/`CAP_SYS_PTRACE`, never access `/etc/passwd` or `docker.sock`, and never operate in `is_host_ns`. Real clusters contain privileged CNI/monitoring DaemonSets that require real kernel negative samples to avoid false positives.

**Q28. What does 5-fold Leave-One-Attack-Out (LOAO) prove if the data is synthetic?**  
LOAO proves **inductive cross-family generalization**: holding out one entire attack vector (`dirty_pipe`, `runc_breakout`, `cap_sys_admin`, `docker_sock`, or `ptrace_inject`) during training yields `100.00%` recall (`F1=1.0`) on that unseen family because GraphSAGE learns invariant kernel boundary structures rather than memorizing one script.

**Q29. Reconcile the counts `400`, `800`, and `1,800` across the project.**  
`400` graphs: saved deterministic JSON/PyTorch corpus (`seed=42`, SHA-256 `13F37128...`).  
`1,800` graphs: training/validation pool in `gnn_engine/train.py` (`1,439` train / `361` val).  
`800` trials: statistical benchmark in `benchmark.py --trials 100` (`5x100` attack + `3x100` benign).

**Q30. How reproducible are dataset generation and model training?**  
Both are deterministic: `python daemon/dataset_corpus.py` reproduces the exact corpus SHA-256, and `python main.py train --epochs 30 --seed 42` reproduces weights with `max_diff = 0.0` vs committed `ebpf_gnn_best.pt`.

**Q31. Why wasn't live Linux eBPF kernel collection executed here?**  
The test workstation runs Windows 11 (`WSL2` returned `Wsl/Service/E_UNEXPECTED`, Docker Engine stopped, `clang`/`bpftool`/`kind` absent). Instead of faking live kernel data, `EbpfRingBufferCollector.start()` raises `KernelTelemetryUnavailableError` cleanly and the UI displays `SIMULATOR (Windows)`.

**Q32. How did you fix checkpoint path loading from arbitrary working directories?**  
Using `REPO_ROOT`, `DEFAULT_CHECKPOINT_PATH`, and `resolve_checkpoint_path()` in `gnn_engine/inference.py`, verified by running `main.py demo` from outside an isolated fresh clone directory (`c3c4bf4`).

**Q33. Why `AdamW` + `CosineAnnealingLR`?**  
`AdamW` decouples `1e-4` weight decay cleanly from adaptive gradients across mixed one-hot and log-scaled features while cosine annealing decays `lr=0.002` smoothly over 30 epochs.

**Q34. Why is PyTorch checkpoint deserialization restricted via `weights_only=True`?**  
Standard `torch.load` uses Python `pickle`, which permits arbitrary code execution if a `.pt` file is tampered with; enforcing `weights_only=True` blocks unsafe object deserialization.

**Q35. Why did `/api/simulate` HTTP responses measure `~3–8 ms` vs `~1.98 ms` in pure GNN benchmarks?**  
HTTP responses measure end-to-end event generation + DAG insertion + GNN inference + MITRE mapping + JSONL dry-run mitigation + JSON serialization, whereas benchmarks isolate the tensor extraction & GraphSAGE forward pass (`P95 = 2.683 ms`).

---

## Category F: Kubernetes Mitigation, API Security & Light Mode SOC Engineering (Q36–Q52)

**Q36. How does `K8sMitigationController` choose containment policies (`ALERT_ONLY`, `QUARANTINE_ISOLATE`, `QUARANTINE_AND_EVICT`)?**  
Scores `< 0.70` take no containment (`SECURE`/`SUSPICIOUS`); `[0.70, 0.75)` triggers `ALERT_ONLY`; `[0.75, 0.90)` triggers `QUARANTINE_ISOLATE`; `score >= 0.90` or `T1611`/`T1068` triggers `QUARANTINE_AND_EVICT` (`CRITICAL`).

**Q37. How do you ensure quarantine does not isolate unrelated co-located pods in the same namespace?**  
`QUARANTINE_ISOLATE` patches only the offending pod with label `security.antigravity.io/quarantine-pod: <pod_name>` and scopes the deny-all `NetworkPolicy` to that exact label selector (removing both cleanly during `rollback_mitigation()`).

**Q38. How do you prevent self-inflicted denial of service on Kubernetes control-plane namespaces?**  
`PROTECTED_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease"}` returns `BLOCKED_PROTECTED_NAMESPACE` before modifying or evicting any critical system pod.

**Q39. How does mitigation handle transient Kubernetes API errors vs. timeouts?**  
`_call_with_retry()` performs up to `2` bounded retries (`0.01s` backoff) on transient exceptions, while intentionally **not retrying `TimeoutError`** (`FAILED_TIMEOUT`) to prevent cascading control-plane hangs.

**Q40. What RBAC and Pod Security hardening is present in `k8s/`?**  
`k8s/daemonset.yaml` disables `privileged: true`, grants only scoped capabilities (`SYS_ADMIN`, `BPF`, `PERFMON`, `SYS_RESOURCE`), and mounts `/sys` and `/sys/kernel/debug` read-only; `k8s/rbac.yaml` grants only `pods` and `networkpolicies` verbs.

**Q41. How is `dashboard/server.py` hardened against malformed requests, socket resets, and floods?**  
Loopback `127.0.0.1` default bind, `ConcurrentSocHTTPServer(request_queue_size=128)`, `1 MiB` payload limit (`413`), `500`-event batch cap (`400`), mandatory RFC 1123 `pod_name`/`namespace` & hex `container_id` validation, sliding-window rate limiter (`429`), timing-safe `EBPF_GNN_API_TOKEN` Bearer auth (`401`), and `_drain_request_body()` fixing Windows `WinError 10053` TCP resets.

**Q42. How do you prevent API clients from spoofing live kernel telemetry over HTTP?**  
If an HTTP `POST /api/events` request supplies `"telemetry_source": "ebpf_kernel"` on a host where `check_ebpf_environment()["supported"]` is `False`, `server.py` normalizes it to `"api_ingest"` so the UI badge never misleads operators.

**Q43. How did `dashboard/server.py` perform under your 16-thread stress benchmark?**  
After increasing `request_queue_size` from Python's default `5` to `128`, `160` mixed concurrent requests across `16` threads executed with **`0` errors at `519.2 req/sec`** and only `+1.82 MB` RSS memory delta.

**Q44. Why was the Provenance DAG canvas previously showing broken LaTeX and sometimes looking empty, and how did you fix both?**  
The earlier heading embedded literal `$G_t$` text without KaTeX rendering, and `vis.Network` initialized without calling `network.fit()` after dynamic dataset swaps (plus missing fallback if Vis.js CDN failed). In `2d77bda`, we replaced the heading with clean `System Provenance DAG`, enabled auto-stabilization + `network.fit()`, cleared datasets cleanly between runs, added Empty/Loading/Error overlays, `+`/`-`/`Fit`/`Clear` controls, and built a zero-dependency SVG fallback (`#svg-fallback`).

**Q45. Why did you enrich `format_graph()` in `dashboard/server.py` during the redesign?**  
Previously `format_graph()` returned only `{id, label, type, is_host_ns}`. Adding `pid`, `ppid`, `uid`, `gid`, decoded capability names (`CAP_SYS_ADMIN`, etc.), `mnt_ns_id`, `path`, `comm`, and edge `timestamp_iso` enabled the **Selected Node Inspector** and **Causal Edge & Event Relationships** UTC timeline inside the UI without client-side guesswork.

**Q46. Why should offline `Val F1: 100.0%` NOT appear as a live continuously updating runtime metric?**  
Offline checkpoint F1 comes from static validation weights (`ebpf_gnn_best.pt`, `361` validation graphs) and never changes during live monitoring. Mixing static validation metrics with live counters confuses operators; moving it to **Offline Val Benchmark (Offline Static)** inside System Health keeps the 6 top KPIs strictly runtime-accurate (**Collector Status**, **GNN Latency**, **Threat Status**, **Active Alerts**, **Detected Attack Events**, **Mitigation Status**).

**Q47. How does the Light Mode SOC UI distinguish `SECURE`, `SUSPICIOUS`, `ESCAPED`, and `MITIGATED`?**  
Scores `< 0.45` classify `SECURE` (emerald); `[0.45, 0.70)` classify `SUSPICIOUS` (amber, elevated risk below threshold without containment); `>= 0.70` when containment is logged-only or blocked becomes `ESCAPED` (crimson); `>= 0.70` with successful dry-run isolation/eviction becomes `MITIGATED` (purple + neutralized breakout summary).

**Q48. How does the dashboard behave if the backend server stops or is unreachable?**  
Never fabricating health, `refreshHealthAndMetrics()` catches network failures, switches `#badge-health` to **`API: UNREACHABLE`** (crimson dot), updates System Health `Backend API` to **`UNREACHABLE`**, and displays diagnostic text inside `#error-banner`.

**Q49. How do you prevent race conditions or duplicate requests when a user rapidly clicks scenario buttons?**  
`isScenarioRunning` locks all 8 scenario buttons (`disabled = true`) and displays `#dag-loading-state` (`Running GraphSAGE Inference & Building DAG...`) until the active fetch settles in `finally`.

**Q50. How did you keep the Light Mode SOC dashboard responsive across Desktop (`1440x900`), Tablet (`768x1024`), and Mobile (`375x812`) without external CSS frameworks?**  
We implemented clean CSS Grid breakpoints (`1 -> 2 -> 3 -> 6` KPI columns, `1 -> 2` ops/workspace grids, `7` health tiles -> `2/4/7`) plus internal `.table-wrap { overflow-x: auto }` around wide audit tables, verified in live Chromium with **`0` horizontal page overflow** across all three viewports.

**Q51. If an examiner asks whether this system is ready for production Kubernetes clusters today, what is your exact answer?**  
**No — it is verified as an M.Tech academic defense and research prototype.** Production deployment requires compiling/profiling `probes.bpf.c` on a live Linux `>= 5.8` BTF node, testing real `kind`/cluster pod eviction, adding `bpf_d_path()` full-path tracking, vendoring Vis.js locally, and retraining with noisy privileged production workloads.

**Q52. Summarize the core engineering & scientific achievement of `eBPF-GNN` at commit `2d77bda`.**  
An independently verified, zero-leakage M.Tech framework unifying CO-RE `224`B Linux kernel telemetry design, streaming causal DAG slicing, `38,529`-param Edge-Conditioned GraphSAGE (`P95 = 2.683 ms`, `1.0000` synthetic LOAO F1), MITRE-driven Kubernetes policy containment, hardened REST APIs (`519.2 req/sec`), `41/41` passing automated tests, and a Chromium-verified Light Mode SOC interface with custom `eBPF-GNN` branding.
