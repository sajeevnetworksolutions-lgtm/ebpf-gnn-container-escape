# Technical Viva Questions and Answers — `eBPF-GNN` (45 Q&As)

## Category A: eBPF & Linux Kernel Instrumentation (Q1–Q6)

**Q1. Why did you choose eBPF CO-RE (`BPF_MAP_TYPE_RINGBUF`) over traditional Linux `auditd` or kernel modules?**  
`auditd` incurs `15%–25%` runtime CPU overhead due to text serialization and frequent user-space context switches, whereas kernel modules risk kernel panics. eBPF runs verifier-checked bytecode inside kernel space and streams fixed-size structs via a shared memory lockless `BPF_MAP_TYPE_RINGBUF`. Using CO-RE (`vmlinux.h` + `bpf_core_read.h`) prevents having to recompile for each minor kernel release.

**Q2. Which 7 Linux kernel hooks are instrumented in `ebpf/probes.bpf.c` and why?**  
1. `tp/syscalls/sys_enter_setns` (tracks namespace transitions / host breaks).  
2. `tp/syscalls/sys_enter_execve` (tracks binary and shell spawning).  
3. `kprobe/vfs_write` (tracks sensitive writes like `/etc/passwd`, `release_agent`, `docker.sock`).  
4. `tp/syscalls/sys_enter_ptrace` (captures cross-process memory injection `T1055`).  
5. `tp/sched/sched_process_fork` (tracks parent-child lineage `CLONE`).  
6. `tp/syscalls/sys_enter_socket` (tracks network communication).  
7. `tp/syscalls/sys_enter_mount` (tracks cgroup filesystem mounting for privilege abuse).

**Q3. How do you ensure exact binary ABI compatibility between C (`struct sys_event_t`) and Python (`ctypes`)?**  
In `ebpf/probes.h`, struct fields are ordered strictly by descending natural alignment (`__u64` -> `__u32` -> `__u16` -> `char[]`) so the C compiler inserts zero implicit padding, locking size to `224` bytes via C11 `_Static_assert`. Python defines matching `RawSysEvent(_fields_)` in `daemon/events.py` with `_pack_ = 1` and verifies parity in `tests/test_ebpf_collector.py`.

**Q4. How does `probes.bpf.c` handle kernel capability layout differences between Linux 5.x and 6.3+?**  
Linux 6.3+ changed `cred->cap_effective` from `.cap[0..1]` (`__u32[2]`) to a unified `.val` (`u64`). We implemented dual-branch CO-RE checking with `bpf_core_field_exists(cred->cap_effective.val)` so capability bitmasks decode reliably on both older 5.x BTF kernels and modern 6.3+ kernels.

**Q5. What happens if ring-buffer events arrive out of monotonic order across multiple CPU cores or if events drop under load?**  
Per-CPU counters (`telemetry_stats` `PERCPU_ARRAY`) track `STAT_EVENTS_SUBMITTED` vs. `STAT_EVENTS_DROPPED` whenever `bpf_ringbuf_reserve` fails, plus `seq_counter` issues an atomic monotonic hint (`__sync_fetch_and_add`). In userspace, `EventReorderBuffer` buffers short windows and sorts events by `(timestamp_ns, seq_no)`.

**Q6. What is the known limitation of your `kprobe/vfs_write` filename capture in `probes.bpf.c`?**  
It currently captures only the leaf `dentry->d_name` (up to `PATH_MAX_LEN = 128`) rather than traversing `d_parent` upward. Full canonical paths (e.g., differentiating `/etc/passwd` from `/tmp/passwd`) require `d_parent` walking or `bpf_d_path()` in `lsm/file_open` hooks on Linux `>= 5.10`.

---

## Category B: Container Escape Threats & MITRE ATT&CK (Q7–Q13)

**Q7. How does the Dirty Pipe (`CVE-2022-0847`) attack sequence appear in syscall provenance?**  
An unprivileged container process splices/writes into a page-cached read-only host file (`/etc/passwd`, `/etc/shadow`, or `/etc/sudoers`) via `VFS_WRITE`, then executes a privileged root shell (`/bin/sh` or `su` -> `/bin/bash`) in host namespace (`T1068`).

**Q8. Explain `CVE-2024-21626` (`runc` CWD file descriptor leak) and how `eBPF-GNN` models it.**  
Due to leaked host directory file descriptors (`/proc/self/fd/7..12`) across container setup, an attacker executes inside the leaked path, invokes `setns` onto `/proc/1/ns/mnt` (host mount namespace `4026531840`), and spawns a host root shell (`T1611 - Escape to Host`).

**Q9. How does `CAP_SYS_ADMIN` `release_agent` cgroup breakout work?**  
A container possessing `CAP_SYS_ADMIN` mounts a cgroup controller (`MOUNT`), writes an arbitrary script path (e.g., `/tmp/cmd`) into `/sys/fs/cgroup/release_agent` (`VFS_WRITE`), writes a exiting PID to `cgroup.procs`, causing the host kernel to execute `/tmp/cmd` as UID `0` in the host namespace (`T1068`).

**Q10. Why is mounting `/var/run/docker.sock` or `/run/containerd/containerd.sock` dangerous?**  
Any workload writing to the container runtime UNIX socket (`VFS_WRITE`) can instruct the host daemon to launch a host-mounted privileged container outside pod boundaries (`MITRE T1610 - Deploy Container`).

**Q11. How does cross-boundary `ptrace` (`T1055`) work and what features detect it?**  
A container running with `CAP_SYS_PTRACE` (`0x00080000`) and shared/host PID access calls `sys_enter_ptrace` (`PTRACE_POKETEXT`, `sub_type=4`) against a host PID (`target_pid`), injecting shellcode without creating a new binary on disk. Even a minimal 2-node, 1-edge graph captures `PTRACE_INJECT` + `CAP_SYS_PTRACE`.

**Q12. Does `uid=0` (running as root inside a container) trigger false alarms in your detector?**  
No. Both our `nginx` master process (`uid=0`), `ci_cd` root build jobs (`uid=0`, `/bin/sh` + `gcc`/`make`), and our live API test (`uid0_only_event` on `/usr/sbin/nginx`, score `0.0027`) stay classified `SECURE`, proving the GNN evaluates multi-feature graph context rather than triggering on `uid=0` alone.

**Q13. How does `classify_mitre_threat()` map an anomalous subgraph to `T1068`, `T1611`, `T1610`, or `T1055`?**  
It inspects edge actions and entity attributes inside the extracted subgraph: `PTRACE_INJECT` or `CAP_SYS_PTRACE` without file/ns escape -> `T1055`; `docker.sock` / `containerd.sock` path -> `T1610`; `SETNS_HOST_ESCAPE` or `/proc/self/fd` or `/proc/1/ns` -> `T1611`; cgroup `release_agent` / `/etc/passwd` / `CAP_SYS_ADMIN` privilege abuse -> `T1068`.

---

## Category C: Provenance Graphs (Q14–Q18)

**Q14. Why use a Directed Acyclic Provenance Graph ($G_t$) instead of scanning individual syscalls?**  
Single syscalls look benign in isolation (`write()`, `mount()`, `execve()`). Multi-stage breakouts only reveal malicious intent through their causal chain connecting process lineage, escalated capabilities, sensitive boundary objects, and host namespace transitions.

**Q15. How do you prevent graph memory explosion in long-running containers?**  
`ProvenanceDAG` enforces: (1) event deduplication (`_seen_events` capped at `50,000` keys), (2) self-loop protection on `CLONE`, (3) bounded BFS `extract_causal_subgraph()` (`max_depth=4`, `max_nodes=80`), and (4) `prune_stale_nodes()` expiring entities older than the `15s` sliding time window.

**Q16. How does `ProvenanceDAG` tolerate out-of-order events where a child event arrives before its parent fork?**  
If `ppid` has not been created yet, `ProvenanceDAG` synthesizes a placeholder parent node `proc_<ppid>`, increments `stats["missing_parents"]`, and later enriches that placeholder attributes in-place when the parent's events arrive.

**Q17. What entity types exist in `G_t` and why?**  
Four entity types modeled after DARPA Transparent Computing: `PROCESS` (`0`), `FILE` (`1`), `SOCKET` (`2`), and `NAMESPACE` (`3`).

**Q18. Does deduplicating identical events break frequency accounting?**  
`dedup_edges=True` removes exact duplicate syscall records matching `(timestamp_ns, pid, event_type, target_pid, target_path)` (such as replayed ring-buffer reads), while distinct timestamps or distinct byte transfers remain retained cleanly as MultiDiGraph edges.

---

## Category D: Graph Neural Networks & GraphSAGE (Q19–Q25)

**Q19. Why did you choose GraphSAGE over Graph Convolutional Networks (GCN) or Graph Attention Networks (GAT)?**  
GCN learns spectral/transductive filters tied to fixed graph structure and scales poorly to unseen PIDs arriving every millisecond. **GraphSAGE is inductive**—it learns shared neighborhood aggregation weights (`W_lin`, `W_edge`) applicable to arbitrary new subgraphs of varying sizes without retraining. Compared to multi-head GAT attention, mean-aggregated GraphSAGE keeps CPU inference deterministic and fast (`P95 = 2.683 ms`).

**Q20. How does your implementation go beyond standard GraphSAGE?**  
Standard GraphSAGE ignores edge attributes. Our `SAGEConvLayer` (`gnn_engine/model.py`) computes edge-conditioned messages via linear edge projection `neighbor_features = ReLU(x[src] + W_edge * phi_E(e_uv))`, injects `phi_E in R^10` encoding syscall type, byte count, and duration, applies `LayerNorm`, residual skip connections across 3 layers, and concatenates global Mean + Max (`scatter_reduce_("amax")`) pooling.

**Q21. Why concatenate Mean Pooling AND Max Pooling at the graph readout layer?**  
Mean pooling captures overall subgraph density/baseline behavior (diluting noise in large benign graphs), while Max pooling (`amax`) acts like a sharp anomaly detector retaining rare high-risk signals (e.g., a single `host_ns=1` or `CAP_SYS_ADMIN=1` node inside a multi-process graph).

**Q22. How many trainable parameters are in your saved `ebpf_gnn_best.pt` model and why is it compact?**  
Exactly **`38,529` parameters** (~`150 KB` state dictionary). Keeping the GNN compact (`hidden_dim=64`, `num_layers=3`) allows single-threaded CPU execution in `< 3 ms` per subgraph within a container sidecar/DaemonSet memory budget (`256Mi`).

**Q23. What happens if telemetry contains negative numbers, missing fields, strings, NaNs, or an empty graph?**  
`extract_node_features()` and `extract_edge_features()` sanitize types, clamp negative integers to `0`, fall back unknown enums to `0`, apply `np.nan_to_num`, and `BreakoutInferenceEngine` handles `num_nodes == 0` gracefully by returning probability `0.0` (logit `-20.0`) rather than crashing. Verified by `test_01_gnn_invalid_and_unknown_feature_resilience`.

**Q24. How is batching handled without PyTorch Geometric installation overhead?**  
`collate_graph_batch()` concatenates node/edge matrices across disjoint subgraphs, offsets `edge_index` per graph, constructs a `batch` membership vector `[N]`, and pools using vectorized PyTorch `index_add_` and `scatter_reduce_(..., reduce="amax")` with zero Python loops during forward passes.

**Q25. Why use `BCEWithLogitsLoss(pos_weight=2.0)` and threshold `0.70`?**  
Class imbalance in training (`1,200` benign vs `600` attack -> `2:1` ratio) makes `pos_weight=2.0` weight missed escapes twice as heavily as false positives during gradient updates, while inference threshold `0.70` suppresses borderline noise unless confidence clearly indicates malicious provenance.

---

## Category E: Dataset Preparation, Training, Bias & Challenging Examiner Questions (Q26–Q35)

**Q26. How do you guarantee there is zero train/validation/test data leakage?**  
In `gnn_engine/dataset.py`, `compute_graph_signature()` hashes sorted node feature rows (excluding trivial graph-size variations alone) and edge features/topology into a canonical SHA-256 signature. `split_dataset_without_leakage()` groups identical signatures together so no matching graph topology ever spans both train and val/test (`train_val_sig_overlap = 0`, corpus `321` unique signatures across `400` graphs with `0` cross-split overlap).

**Q27. Wait — why did you say earlier there is a synthetic separability caveat? Isn't `100%` F1 suspicious?**  
**[Challenging Question]** Yes — `100%` accuracy on synthetic benchmarks must never be presented as real-world proof! Earlier during auditing, we discovered and removed obvious binary-name shortcuts (`./dirtypipe`, `cgroup_esc`). Even after removing name shortcuts and verifying `0` signature overlap, `TelemetryGenerator` never emits legitimate host-namespace workloads or benign `/etc/passwd` accesses. Because `is_host_ns`, `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, and sensitive path flags remain exclusively positive in synthetic attacks, the GNN learns clean separation on synthetic data. On noisy production nodes with privileged DaemonSets, real-world training telemetry will be needed and accuracy will realistically be lower than `100%`.

**Q28. If live Linux kernel traces aren't included, what makes your Leave-One-Attack-Out (LOAO) evaluation meaningful?**  
LOAO holds out an entire attack family (`dirty_pipe`, `runc_breakout`, `cap_sys_admin`, `docker_sock`, or `ptrace_inject`) from training and verifies that the GraphSAGE weights trained only on the remaining 4 families transfer inductively (`100.00%` recall, `1.0000` F1 across all 5 folds) to unseen escape topologies sharing fundamental kernel security invariants (capability escalation, namespace hopping, boundary writes) rather than memorizing per-CVE signatures.

**Q29. Clarify the three different numbers in your project: `400`, `800`, and `1,800` graphs.**  
- `400` graphs: Deterministic static corpus (`data/provenance_corpus.json` & `.pt`, `150` benign + `250` attack, `seed=42`, SHA-256 `13F37128...`).  
- `1,800` graphs: In-memory training split generated by `gnn_engine/train.py` (`1,200` benign + `600` attack -> `1,439` train / `361` val).  
- `800` trials: Statistical benchmark run in `benchmark.py --trials 100` (`5` attack vectors x `100` = `500` attack + `3` benign workloads x `100` = `300` benign).

**Q30. How reproducible is your training and dataset generation?**  
Bit-for-bit deterministic under fixed seeds: running `python daemon/dataset_corpus.py` (`seed=42`) reproduces the exact SHA-256 hash of `provenance_corpus.json`, and retraining via `python main.py train --epochs 30 --seed 42` reproduces weights with `max_diff = 0.0` against committed `ebpf_gnn_best.pt`.

**Q31. Why hasn't live Linux eBPF kernel validation been completed yet?**  
The development and audit workstation runs Windows 11, where WSL2 distro startup returned `Wsl/Service/E_UNEXPECTED`, `com.docker.service` is stopped, and `clang`/`bpftool`/`kind` are absent. Rather than faking Linux output on Windows, `EbpfRingBufferCollector.start()` explicitly raises `KernelTelemetryUnavailableError`, and all Windows validations strictly label `telemetry_source="synthetic_simulator"` and `SIMULATOR (Windows)`.

**Q32. If you run `main.py demo` from outside the repository directory, how does it find the model weights?**  
Previously it failed if CWD wasn't repo root because it passed a relative path `"gnn_engine/weights/ebpf_gnn_best.pt"`. We fixed this in `gnn_engine/inference.py` via `REPO_ROOT`, `DEFAULT_CHECKPOINT_PATH`, and `resolve_checkpoint_path()`, verified in an isolated fresh clone (`c3c4bf4`) invoked from an outside working directory.

**Q33. Why use `AdamW` + `CosineAnnealingLR` instead of vanilla SGD?**  
`AdamW` decouples L2 weight decay (`1e-4`) cleanly from adaptive gradient moments across heterogeneous sparse one-hot/continuous features, while cosine annealing smoothly decays learning rate from `0.002` across `30` epochs without manual step drops.

**Q34. Why did single-subgraph latency show `~0.77 ms`–`1.98 ms` in benchmarks vs `~3–8 ms` in live HTTP responses?**  
Benchmark latency times pure tensor extraction + GNN forward pass with warmed CPU cache (`torch.set_num_threads(1)`), whereas `/api/simulate` HTTP responses include full synthetic event generation, DAG construction, MITRE mapping, dry-run mitigation logging, JSON serialization, and HTTP transport. Both stay well interactive; pure GNN inference P95 is `2.683 ms` (`< 5.0 ms` target).

**Q35. How do you protect PyTorch model loading against pickle arbitrary code execution (RCE)?**  
All model loads in `gnn_engine/inference.py` and `dashboard/server.py` strictly enforce `torch.load(..., map_location=..., weights_only=True)`, blocking arbitrary Python object deserialization.

---

## Category F: Kubernetes Security, Mitigation, API Hardening & Stress (Q36–Q45)

**Q36. How does `K8sMitigationController` decide between `ALERT_ONLY`, `QUARANTINE_ISOLATE`, and `QUARANTINE_AND_EVICT`?**  
Breakout score `< 0.70`: no mitigation. `0.70 <= score < 0.75`: `ALERT_ONLY` (audit only). `0.75 <= score < 0.90`: `QUARANTINE_ISOLATE` (pod-scoped deny-all `NetworkPolicy` + forensic freeze, reversible via `rollback_mitigation()`). `score >= 0.90` or immediate breakout techniques `T1611`/`T1068`: `QUARANTINE_AND_EVICT` (`CRITICAL`, pod-scoped isolation + `GracePeriod=0s` eviction).

**Q37. How do you stop autonomous quarantine from isolating innocent neighbor pods in the same namespace?**  
Initially, a naive `podSelector: {}` would isolate the whole namespace. We hardened `daemon/k8s_mitigation.py` to label only the offending pod (`security.antigravity.io/quarantine-pod: <pod_name>`) and target the created `NetworkPolicy` specifically to that label selector, removing the label and policy cleanly during `rollback_mitigation()`.

**Q38. What happens if an attack occurs inside `kube-system` or `kube-node-lease`?**  
To prevent self-DOSing control-plane pods, `K8sMitigationController` checks `PROTECTED_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease"}` and returns `status="BLOCKED_PROTECTED_NAMESPACE"` instead of deleting critical system pods.

**Q39. How does mitigation handle transient Kubernetes API server failures vs. hangs/timeouts?**  
`_call_with_retry()` performs bounded exponential/fixed retries (`max_retries=2`, `retry_backoff_seconds=0.01`) on transient exceptions, while intentionally **not** retrying `TimeoutError` so timed-out control-plane calls fail fast (`FAILED_TIMEOUT`) rather than multiplying request stalls.

**Q40. What RBAC and Pod security context least-privilege hardening exist in `k8s/`?**  
`k8s/daemonset.yaml` sets `privileged: false` with scoped Linux capabilities (`SYS_ADMIN`, `BPF`, `PERFMON`, `SYS_RESOURCE`) and mounts `/sys` and `/sys/kernel/debug` read-only (`readOnly: true`). `k8s/rbac.yaml` grants only `pods` and `networkpolicies` verbs required for watch/isolate/evict.

**Q41. How is the REST API in `dashboard/server.py` hardened against malformed input, abuse, or Windows socket drops?**  
1. Default loopback bind (`127.0.0.1`).  
2. `1 MiB` request size limit (`413`), `500`-event batch limit (`400`), RFC 1123 `pod_name`/`namespace` validation (`400`), hex `container_id` regex (`400`), mandatory `pod_name` on `/api/events`.  
3. Sliding-window rate limiter (`429 Too Many Requests`), optional timing-safe `EBPF_GNN_API_TOKEN` Bearer auth (`401`).  
4. `ConcurrentSocHTTPServer` (`request_queue_size=128`) + `_drain_request_body()` fixing Windows `WinError 10053` TCP resets during `401`/`413`/`429` responses.

**Q42. How do you prevent clients from spoofing live kernel telemetry over `POST /api/events`?**  
In `dashboard/server.py`, if an untrusted client submits `"telemetry_source": "ebpf_kernel"` on a host where `check_ebpf_environment()["supported"]` is `False`, the API overrides it to `"api_ingest"` so the SOC badge (`SOURCE: ...`) never falsely claims live kernel capture.

**Q43. What happened under your 16-thread stress test and what throughput did you measure?**  
Initial stress testing exposed SYN backlog timeouts in Python's default `ThreadingHTTPServer` (`request_queue_size = 5`). After upgrading to `ConcurrentSocHTTPServer(request_queue_size=128)`, `160` concurrent mixed REST calls across `16` worker threads achieved **`519.2 req/sec`** with **`0` errors** (`+1.82 MB` RSS delta).

**Q44. If an external examiner asks: "Is this ready for production Kubernetes deployment right now?" how should you answer?**  
State clearly: **No — it is verified for M.Tech academic defense and demonstration as a simulation-validated prototype.** While all C eBPF sources, PyTorch GNN weights, APIs, tests (`41/41`), and K8s manifests are implemented, production deployment requires live Linux `>= 5.8` BTF compilation (`make -C ebpf`), live `kind`/production K8s cluster testing, air-gapped UI asset bundling, and retraining/calibrating on real noisy host telemetry.

**Q45. Summarize your primary research and engineering contributions in one crisp statement.**  
`eBPF-GNN` bridges low-level CO-RE Linux kernel ABI design (`224`B struct parity + dual-branch `cap_effective`), bounded streaming DAG causal provenance, edge-conditioned inductive GraphSAGE (`38,529` params, `< 3 ms` CPU latency, `0` train/test signature overlap), MITRE ATT&CK-mapped Kubernetes policy containment, and a verified security-hardened Light Mode SOC dashboard.
