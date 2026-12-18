# 8–12 Minute Live Defense & Demonstration Script — `eBPF-GNN`

**Target Audience:** M.Tech Project Evaluation Panel / External Examiner  
**Total Duration:** 10 Minutes (fits comfortably within 8–12 min window)  
**Pre-Demo Launch Command:**  
```bash
python -u main.py dashboard --host 127.0.0.1 --port 8080
```
Open **`http://127.0.0.1:8080/`** in Chromium/Chrome before starting.

---

## Minute-by-Minute Demonstration Script

### `[00:00 – 01:30]` Part 1 — Honest System Overview & Badge Disclosure
- **Point to top header badges:**
  - `HEALTH: OK (GNN)` — confirms the trained GraphSAGE checkpoint (`ebpf_gnn_best.pt`, `38,529` parameters) is loaded cleanly on CPU via `weights_only=True`.
  - `SOURCE: synthetic_simulator` and `COLLECTOR MODE: SIMULATOR (Windows)` — explain upfront to examiners:
    > *"On this Windows evaluation machine, we do not fake live Linux kernel instrumentation. The C CO-RE eBPF probes (`ebpf/probes.bpf.c`) and `ctypes` 224-byte ABI decoder are implemented and ABI-tested, while live kernel capture requires Linux `>= 5.8` with BTF. Here on Windows, `TelemetryGenerator` injects ABI-compatible syscall events marked `synthetic_simulator`, while the Provenance DAG, GraphSAGE PyTorch neural network, MITRE mapper, REST API, and audit pipeline run for real."*
  - `K8s: simulation_dry_run` — explain that Kubernetes mitigation runs real policy selection and JSONL audit logging in dry-run mode (unit-tested with mock `CoreV1Api`/`NetworkingV1Api` clients because no live `kind`/Minikube cluster is attached on Windows).

---

### `[01:30 – 03:30]` Part 2 — Benign Workloads (Proving Zero False Positives)
Walk through the three gray/neutral preset buttons and explain why legitimate workloads stay `SECURE`:
1. **Click `Nginx`** (`web-frontend-pod`):
   - **What runs:** `CLONE` worker, `SOCK_CREATE` (`0.0.0.0:80`), static asset `EXECVE`, and log `VFS_WRITE` (`/var/log/nginx/access.log`) with `CAP_NET_BIND_SERVICE` inside an isolated namespace.
   - **Expected Output:** Threat status `SECURE`, breakout score `0.0%`, green risk bar, `MITRE: None (Benign)`, latency `~2–4 ms`, **0 alert rows added**, no quarantine triggered.
2. **Click `Redis`** (`redis-cache-pod`):
   - **What runs:** Socket cache traffic (`127.0.0.1:6379`) + `redis-rdb-bgsave` writes to `/data/dump.rdb` / `/data/appendonly.aof`.
   - **Expected Output:** `SECURE`, `0.0%`, Vis.js DAG shows `PROCESS -> SOCKET` and `PROCESS -> FILE` edges, **0 alerts added**.
3. **Click `CI/CD Build`** (`ci-runner-pod`):
   - **What runs (Hard Negative):** `/bin/sh` invoking compilers/utilities (`gcc`/`make`/`python3`/`curl`) with `uid=0` inside container and writing temporary artifacts (`/tmp/build.log`).
   - **Talking Point:** *"Examiners often ask if running `/bin/sh` as `uid=0` inside a container causes false positives. `CI/CD Build` verifies that our GraphSAGE detector distinguishes legitimate root container tooling from host-namespace breakouts: score remains `0.0%`, `SECURE`."*

---

### `[03:30 – 06:30]` Part 3 — Five Zero-Day & Escape Attack Scenarios + GraphSAGE + MITRE Walkthrough
Click each red/amber/purple/orange exploit preset sequentially and highlight how the Provenance DAG, GraphSAGE confidence, MITRE ATT&CK taxonomy, and mitigation policies respond:

1. **Click `Dirty Pipe`** (`vulnerable-web-pod`, `CVE-2022-0847`):
   - **Graph & Telemetry:** Unprivileged container binary overwrites `/etc/passwd`, `/etc/shadow`, or `/etc/sudoers` and escalates to a root host shell.
   - **Expected Output:** Threat status flips to **`ESCAPED!`**, score jumps to **`100.0%`**, latency `~2.5–4 ms`, MITRE maps to **`T1068` (Exploitation for Privilege Escalation)**, Policy **`QUARANTINE_AND_EVICT`** (`CRITICAL`), new row appears in `Real-Time Alert & Containment Audit History`.
2. **Click `runc Leak`** (`attacker-job-pod`, `CVE-2024-21626`):
   - **Graph & Telemetry:** Process opens leaked `/proc/self/fd/<fd>`, invokes `SETNS` onto host mount namespace (`/proc/1/ns/mnt`), spawns host `/bin/sh`. Notice the **red `Host Root` node** in the Vis.js Provenance DAG!
   - **Expected Output:** **`ESCAPED!`**, **`100.0%`**, MITRE **`T1611` (Escape to Host)**, `QUARANTINE_AND_EVICT` logged.
3. **Click `CAP_SYS_ADMIN`** (`privileged-agent-pod`):
   - **Graph & Telemetry:** Process with capability `CAP_SYS_ADMIN` executes `MOUNT`, writes `/tmp/cmd` -> `/sys/fs/cgroup/release_agent` -> `cgroup.procs`, triggering host root execution.
   - **Expected Output:** **`ESCAPED!`**, **`100.0%`**, MITRE **`T1068` (Privilege Escalation)**.
4. **Click `Docker Sock`** (`monitoring-pod`):
   - **Graph & Telemetry:** Container writes directly to mounted `/var/run/docker.sock` or `/run/containerd/containerd.sock` to spawn a host-privileged container/shell.
   - **Expected Output:** **`ESCAPED!`**, **`100.0%`**, MITRE **`T1610` (Deploy Container)**.
5. **Click `ptrace T1055`** (`debug-pod`):
   - **Graph & Telemetry:** Process holding `CAP_SYS_PTRACE` executes `PTRACE_POKETEXT` against a host target PID (`proc_XXX`). Minimal 2-node, 1-edge graph.
   - **Expected Output:** **`ESCAPED!`**, **`100.0%`**, MITRE **`T1055` (Process Injection)**.

---

### `[06:30 – 08:30]` Part 4 — Live Custom Event Ingestion (`POST /api/events`) & Error Handling
Prove that detection is computed dynamically by the model—not hardcoded to those 8 buttons:
1. Scroll to **Live Telemetry Event Ingestion (`POST /api/events`)**. Badge at top switches to **`SOURCE: api_ingest`** when submitted.
2. **Test 1 (Custom Escape):**
   - Pod Name: `demo-escape-pod`, Namespace: `production`, Syscall: `2 - SETNS (Namespace Hop)`, Path: `/proc/1/ns/mnt`, **Check** `Host Namespace (UID 0 + CAP_SYS_ADMIN)`.
   - Click **Submit Telemetry Event**.
   - **Expected Output:** Live inference yields **`ESCAPED!`** (`100.0%`), **`T1611`**, new audit table row `api_ingest | MITIGATED`.
3. **Test 2 (Custom Input Validation):**
   - Change Pod Name to `INVALID_POD!`, click **Submit Telemetry Event**.
   - **Expected Output:** Top red `#error-banner` renders `"pod_name is required and pod_name/namespace must be valid RFC 1123 Kubernetes names"`. Click **Dismiss**.

---

### `[08:30 – 10:00]` Part 5 — Simulated Mitigation Policies, Rollback & CLI Benchmark Evidence
1. Scroll to **Kubernetes Mitigation Controls (`POST /api/mitigate`)**:
   - Target Pod: `demo-target-pod`, Namespace: `production`.
   - Select **`QUARANTINE_ISOLATE`** -> Click **Execute Mitigation** -> Observe pod-scoped `NetworkPolicy` isolation logged in the dark terminal `#mitigation-log`.
   - Select **`ALERT_ONLY`** -> Click **Execute Mitigation** -> Observe non-destructive `[ALERT_LOGGED]` entry.
   - Click **`Rollback Quarantine`** -> Observe `[ROLLED_BACK]` label removal & `NetworkPolicy` deletion simulation.
2. **Reload Page (`F5`):** Confirm alerts persist from server memory/logs.
3. *(Optional if terminal is open)* Run `python -m pytest -v` (`41 passed`) or show [benchmark_report.json](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/logs/benchmark_report.json) (`800` trials, `P95 = 2.683 ms`, 5-fold LOAO `1.0000` F1).
