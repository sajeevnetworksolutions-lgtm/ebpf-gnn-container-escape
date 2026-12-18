# Complete 10-Minute Project Demonstration Script — `eBPF-GNN`

**Verified Baseline:** Commit `2d77bdace65a593015d150ac8c1257e7c24d0c0a`  
**Live URL:** `http://127.0.0.1:8080/`  
**Pre-Demo Terminal Launch:**  
```bash
python -u main.py dashboard --host 127.0.0.1 --port 8080
```

---

## `[00:00 – 01:30]` Part 1: Honest Environment, Header Badges & 6 KPI Cards
1. **Point to the Top Header Badges:**
   - `HEALTH: OK (GNN)` (pulsing green dot) — confirms backend REST server and trained PyTorch GraphSAGE checkpoint (`ebpf_gnn_best.pt`, `38,529` parameters) are loaded on CPU via `weights_only=True`.
   - `COLLECTOR: SIMULATOR (Windows)` and `SOURCE: synthetic_simulator` — state transparently to examiners:
     > *"On Windows 11, live Linux kernel eBPF capture is blocked (`KernelTelemetryUnavailableError`). All C probes (`ebpf/probes.bpf.c`) and the 224-byte `ctypes` ABI are compiled-ready and unit-tested, while live events here are generated deterministically by `TelemetryGenerator` (`synthetic_simulator`) or live HTTP ingestion (`api_ingest`) and processed through the actual Provenance DAG and PyTorch GraphSAGE model."*
   - `K8s: simulation_dry_run` and `UPDATED: ...Z` — state clearly that Kubernetes containment policies execute in `simulation_dry_run` mode (verified separately with mock `CoreV1Api`/`NetworkingV1Api` tests) rather than mutating a live cluster.
2. **Walk across the 6 Runtime KPI Cards:**
   - Point out **Collector Status**, **GNN Inference Latency** (`~2–4 ms`), **Threat Status** (`SECURE` / `SUSPICIOUS` / `ESCAPED` / `MITIGATED`), **Active Alerts**, **Detected Attack Events**, and **Mitigation Status** (`DRY-RUN`).
   - Scroll briefly to **System Health & Telemetry Diagnostics** at the bottom to show how static **Offline Validation F1 (`100.0% · Offline Static`)** is intentionally separated from live runtime statistics, alongside the live **Recent Inference Latency Trace** bar chart.

---

## `[01:30 – 03:30]` Part 2: Benign Workloads & Provenance DAG Features
Click each benign button under **Benign Kubernetes Workloads**:
1. **Click `Nginx`** (`web-frontend-pod`):
   - **Observe:** Status `SECURE` (emerald), breakout confidence `0.0%`, `MITRE: None (Benign)`, `0` alerts added.
   - **Inspect Provenance DAG (`7 nodes · 6 edges`):** Note the centered Cyan (`Process`), Blue (`Socket`), and Amber (`File`) nodes — zero broken LaTeX in the heading (`System Provenance DAG`). Click **`+`**, **`-`**, **`Fit`**, and click any node to populate the **Selected Node Inspector** (`PID`, `UID`, `Capabilities`, `Namespace Inode`) and **Causal Edge & Event Relationships** UTC timestamps.
2. **Click `Redis`** (`redis-cache-pod`):
   - **Observe:** `SECURE`, `0.0%`, Vis.js DAG transitions cleanly without stale Nginx nodes (`4 nodes · 3 edges`: `redis-server`, sockets, `/data/dump.rdb` or `appendonly.aof`), `0` alerts created.
3. **Click `CI/CD Build`** (`ci-runner-pod`):
   - **Observe:** Hard-negative workload running `/bin/sh` -> `gcc`/`make`/`python3`/`curl` even as container `uid=0` stays `SECURE` (`0.0%`), proving GraphSAGE does not naively flag shells or container `uid=0` as breakouts.
4. *(Quick empty-state check)* Click **`Clear`** on the DAG toolbar -> show the clean `No Provenance Graph Loaded` empty state (`0 nodes · 0 edges`).

---

## `[03:30 – 06:15]` Part 3: Five Attack Vectors, MITRE Mapping & Dry-Run Mitigation
Click each attack vector under **Container Escape & Privilege Escalation Vectors**:
1. **Click `Dirty Pipe`** (`vulnerable-web-pod`, `CVE-2022-0847`):
   - **Observe:** Status flips to **`MITIGATED`** (purple/crimson breakout neutralized), breakout confidence **`100.0%`**, latency `~2.5–4 ms`, MITRE **`T1068 (Exploitation for Privilege Escalation)`**, Crimson **Host Root** node (`/etc/passwd` / `/etc/shadow` / `/etc/sudoers`), policy **`QUARANTINE_AND_EVICT · simulation_dry_run`**, new alert row added.
2. **Click `runc Leak`** (`attacker-job-pod`, `CVE-2024-21626`):
   - **Observe:** **`MITIGATED` (`100.0%`)**, MITRE **`T1611 (Escape to Host)`**, Purple Namespace + Crimson Host Root chain (`/proc/self/fd/*` -> `SETNS` -> `/proc/1/ns/mnt` -> `/bin/sh`).
3. **Click `CAP_SYS_ADMIN`** (`privileged-agent-pod`):
   - **Observe:** **`MITIGATED` (`100.0%`)**, `6 nodes · 6 edges`, MITRE **`T1068`**, causal sequence `MOUNT` -> `/tmp/cmd` -> `/sys/fs/cgroup/release_agent` -> host shell execution.
4. **Click `Docker Sock`** (`monitoring-pod`):
   - **Observe:** **`MITIGATED` (`100.0%`)**, `4 nodes · 3 edges`, MITRE **`T1610 (Deploy Container)`** via `/var/run/docker.sock` or `/run/containerd/containerd.sock`.
5. **Click `ptrace T1055`** (`debug-pod`):
   - **Observe:** **`MITIGATED` (`100.0%`)**, `2 nodes · 1 edge`, MITRE **`T1055 (Process Injection)`** via `PTRACE_POKETEXT` + `CAP_SYS_PTRACE`.
6. **Demonstrate Attack -> Benign Recovery:** Click **`Nginx`** again -> status flips cleanly back to **`SECURE` (`0.0%`)** and stale attack nodes disappear.

---

## `[06:15 – 08:15]` Part 4: Live Custom Telemetry Ingestion (`POST /api/events`) & Filtering
1. **Alert History Filter Test:** Scroll to **Alert & Containment Audit History**, select **`T1611`** in `#alert-filter-mitre` (filters to `attacker-job-pod`), type `vulnerable` in search box after resetting to `ALL` (filters to `vulnerable-web-pod`), then clear filter.
2. **Submit Live Benign Event (`POST /api/events`):**
   - Set Pod=`demo-web-pod`, Namespace=`production`, Type=`1 - EXECVE`, PID=`5100`, PPID=`1`, UID=`1000`, Command=`nginx`, Target Path=`/usr/sbin/nginx`, leave checkboxes unchecked.
   - Click **`Submit Telemetry Event`** -> Badge updates to **`SOURCE: api_ingest`**, green banner confirms `SECURE` (~`2.6%`), zero alerts added.
3. **Submit Live Escape Event (`POST /api/events`):**
   - Set Pod=`demo-escape-pod`, Type=`2 - SETNS`, Path=`/proc/1/ns/mnt`, check **`Host Namespace (UID 0 + CAP_SYS_ADMIN)`**.
   - Click **`Submit Telemetry Event`** -> Score hits `100.0%`, **`MITIGATED`**, **`T1611`**, new `api_ingest` alert row appears.
4. **Submit Invalid Payload (`400` Validation):**
   - Set Pod=`BAD_POD!`, click **`Submit Telemetry Event`** -> red `#error-banner` renders strict RFC 1123 error (`HTTP 400`). Click **`Dismiss`**.

---

## `[08:15 – 10:00]` Part 5: Containment Policies, Reload & Automated Tests
1. **Manual Policy Walkthrough (`Kubernetes Mitigation Controls · SIMULATED DRY-RUN`):**
   - Target Pod=`suspect-pod-01`, Namespace=`production`:
     - Click **`QUARANTINE_ISOLATE`** -> shows pod-scoped `NetworkPolicy` isolation (dry-run).
     - Click **`ALERT_ONLY`** -> shows non-destructive audit log entry (`ALERT_LOGGED`).
     - Click **`ROLLBACK`** -> shows label & `NetworkPolicy` cleanup (`ROLLED_BACK`).
2. **Reload Persistence:** Press `F5` (Reload) -> confirm `ONLINE (HTTP 200)` and persisted alert rows remain visible.
3. **CLI Test Proof (in terminal):** Run `python -m pytest -v` to show **`41 passed`**, and point panel to [benchmark_report.json](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/logs/benchmark_report.json) (`800` trials, `P95 = 2.683 ms`, 5-fold LOAO `1.0000` F1).
