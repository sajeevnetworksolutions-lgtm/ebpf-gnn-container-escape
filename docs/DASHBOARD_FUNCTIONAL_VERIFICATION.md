# SOC Dashboard & API Functional Verification Report — `eBPF-GNN`

**Target URL:** `http://127.0.0.1:8080/`  
**Verified Code Commit:** `c3c4bf4` (`main`)  
**Host OS / Runtime:** Windows 11 (`Python 3.11.2`, `torch 2.12.0+cpu`), Headless Chromium (Desktop `1440x900` & Mobile `375x812`)  
**Status Legend:**  
- `PASS` — Directly operated in live Chromium and/or via HTTP API with observed behavior.  
- `SIMULATED` — Verified functionally in software/Chromium/API using synthetic syscall generators and `simulation_dry_run` Kubernetes containment (no live Linux kernel probes or real K8s cluster).  
- `BLOCKED` — Live Linux kernel ring-buffer execution and live Kubernetes cluster API enforcement blocked on Windows 11 host.  
- `FAIL` — Tested and broken.

---

## 1. Verification Classification Summary

| Category | Status | Scope & Evidence |
| :--- | :--- | :--- |
| Browser Page Load, Console & Assets (`http://127.0.0.1:8080/`) | **PASS** | HTTP `200`, `0` JS console/page errors, `0` unintended network failures across desktop & mobile sessions. |
| All 8 Scenario Buttons in Chromium (`Nginx`, `Redis`, `CI/CD Build`, `Dirty Pipe`, `runc Leak`, `CAP_SYS_ADMIN`, `Docker Sock`, `ptrace T1055`) | **PASS** (**SIMULATED** telemetry) | Individually clicked in live Chromium (`200 OK` each); `<canvas>` graph, score, latency, MITRE card, mitigation log, and alert history updated for every scenario. |
| Benign Non-Quarantine Discipline (`Nginx`, `Redis`, `CI/CD Build`, valid benign ingest, `uid=0` non-escape) | **PASS** | Score `0.0%`–`2.6%`, `SECURE` status, `0` alert rows added, `0` quarantine actions triggered. |
| Custom Event Ingestion (`POST /api/events`) | **PASS** | Verified valid, invalid JSON (`400`), missing `pod_name`/`events` (`400`), invalid `event_type` (`400`), host NS (`100.0%` `T1611`), UID `0` alone (`0.27%` `SECURE`), `CAP_SYS_ADMIN` (`100.0%` `T1068`), 4-event causal batch (`99.93%` `T1068`), and `ebpf_kernel` spoof guard (`api_ingest`). |
| Mitigation Policies & Rollback (`POST /api/mitigate`) | **SIMULATED** | Verified `QUARANTINE_ISOLATE`, `QUARANTINE_AND_EVICT`, `ALERT_ONLY`, and `Rollback Quarantine` via UI + API (`200 OK`), including `logs/mitigation_audit.jsonl` persistence in `simulation_dry_run` mode. |
| Checkpoint Path & Fresh-Clone Isolation | **PASS** | Commit `c3c4bf4` cloned into isolated temp directory; `main.py demo` invoked from outside repo CWD resolved `...\ebpf-gnn-fresh-check\gnn_engine\weights\ebpf_gnn_best.pt` and `pytest -v` passed `41/41` tests. |
| Page Reload, Repeated Clicks & Mobile (`375x812`) Responsiveness | **PASS** | Repeated click bursts incremented alerts cleanly; `page.reload()` preserved `10` alert rows; Mobile width `360px <= 375px` (`0` overflow) with interactive attack button verified. |
| Honest Environment & Simulation Mode Badges | **PASS** | Header displays `HEALTH: OK (GNN)`, `SOURCE: synthetic_simulator` (or `api_ingest`), `K8s: simulation_dry_run`, and KPI displays `SIMULATOR (Windows)`. |
| Live Linux eBPF Kernel Telemetry (`probes.bpf.c`) | **BLOCKED** | Windows 11 lacks Linux kernel `>=5.8` BTF / ring buffer; real `ebpf_kernel` capture not active. |
| Real Kubernetes Cluster Enforcement (`NetworkPolicy` / Pod Eviction) | **BLOCKED** | No live `kind`/`minikube` Kubernetes cluster available on host; mitigation verified only in `simulation_dry_run` and mocked unit tests. |

---

## 2. All 8 Scenario Buttons — Chromium & API Evidence

Each button was clicked individually in live Chromium (`1440x900`) and verified against full `/api/simulate` responses and `logs/mitigation_audit.jsonl`:

| Button | Browser Click HTTP | Classification & Score | MITRE ATT&CK Mapping | Browser Canvas & API Graph Size | Alert Table & Risk Bar Update | Mitigation & Audit Log (`simulation_dry_run`) |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- |
| **Nginx** | `200` | `SECURE` (`0.0%`, `2.46 ms` browser / `8.36 ms` API) | `None (Benign)` | `<canvas>` `752x460.6`; `7` nodes, `6` edges | Risk `0.0%` (green); `0` alerts added | `[PASS] web-frontend-pod`; no quarantine |
| **Redis** | `200` | `SECURE` (`0.0%`, `4.17 ms` browser / `4.27 ms` API) | `None (Benign)` | `<canvas>` `752x484.5`; `5` nodes, `4` edges | Risk `0.0%` (green); `0` alerts added | `[PASS] redis-cache-pod`; no quarantine |
| **CI/CD Build** | `200` | `SECURE` (`0.0%`, `4.09 ms` browser / `2.73 ms` API) | `None (Benign)` | `<canvas>` `752x484.5`; `5` nodes, `4` edges | Risk `0.0%` (green); `0` alerts added | `[PASS] ci-runner-pod`; no quarantine |
| **Dirty Pipe** | `200` | `ESCAPED!` (`100.0%`, `2.71 ms` browser / `3.47 ms` API) | `T1068` (Privilege Escalation) | `<canvas>` `752x532.5`; `5` nodes, `4` edges | Risk `100.0%` (red); alert row added | `QUARANTINE_AND_EVICT` -> `MITIGATED` (`4.95 ms` browser) |
| **runc Leak** | `200` | `ESCAPED!` (`100.0%`, `2.77 ms` browser / `4.05 ms` API) | `T1611` (Escape to Host) | `<canvas>` `752x532.5`; `5` nodes, `4` edges | Risk `100.0%` (red); alert row added | `QUARANTINE_AND_EVICT` -> `MITIGATED` (`6.39 ms` browser) |
| **CAP_SYS_ADMIN** | `200` | `ESCAPED!` (`100.0%`, `4.42 ms` browser / `3.68 ms` API) | `T1068` (Privilege Escalation) | `<canvas>` `752x564.5`; `6` nodes, `6` edges | Risk `100.0%` (red); alert row added | `QUARANTINE_AND_EVICT` -> `MITIGATED` (`2.54 ms` browser) |
| **Docker Sock** | `200` | `ESCAPED!` (`100.0%`, `3.82 ms` browser / `3.21 ms` API) | `T1610` (Deploy Container) | `<canvas>` `752x516.5`; `4` nodes, `3` edges | Risk `100.0%` (red); alert row added | `QUARANTINE_AND_EVICT` -> `MITIGATED` (`3.36 ms` browser) |
| **ptrace T1055** | `200` | `ESCAPED!` (`100.0%`, `6.47 ms` browser / `3.58 ms` API) | `T1055` (Process Injection) | `<canvas>` `752x500.5`; `2` nodes, `1` edge | Risk `100.0%` (red); alert row added | `QUARANTINE_AND_EVICT` -> `MITIGATED` (`2.72 ms` browser) |

---

## 3. Custom Telemetry Ingestion (`POST /api/events`)

Verified in Chromium UI (`#btn-submit-event`) and live API calls against the updated server:

| Test Case | HTTP | Score & Classification | Expected Behavior Verified |
| :--- | :---: | :--- | :--- |
| Valid benign event (`api-valid-benign`) | `200` | `0.0264` (`SECURE`) | Added `1` event, `0` mitigation triggered |
| Invalid JSON (`{bad json`) | `400` | — | Clean JSON parse error returned |
| Missing `pod_name` field | `400` | — | Rejected (`pod_name is required and pod_name/namespace must be valid RFC 1123 Kubernetes names`) |
| Missing `events` list | `400` | — | Rejected (`events non-empty list is required`) |
| Invalid `event_type` (`99`) | `400` | — | Rejected (`Invalid event payload: unsupported event_type 99`) |
| Invalid pod name in UI (`BAD_POD!`) | `400` | — | `#error-banner` displayed error in Chromium and dismissed cleanly |
| Host namespace hop (`mnt_ns_id=4026531840`, `SETNS`) | `200` | `1.0000` (`ESCAPED!`, `T1611`) | Triggered `QUARANTINE_AND_EVICT` (`MITIGATED`) + audit entry |
| `UID 0` only without escape privileges (`/usr/sbin/nginx`) | `200` | `0.0027` (`SECURE`) | Confirmed `UID 0` alone does not cause false-positive quarantine |
| `CAP_SYS_ADMIN` (`0x200000`, `/sys/fs/cgroup/release_agent`) | `200` | `1.0000` (`ESCAPED!`, `T1068`) | Triggered `QUARANTINE_AND_EVICT` (`MITIGATED`) + audit entry |
| 4-event causal attack chain batch (`api-batch-pod`) | `200` | `0.9993` (`ESCAPED!`, `T1068`) | Added all `4` events (`events_added=4`), triggered `MITIGATED` |
| Spoofed `telemetry_source="ebpf_kernel"` over HTTP | `200` | Clamped to `api_ingest` | Prevented false `SOURCE: ebpf_kernel` badge on Windows host |

---

## 4. Mitigation Policies (`POST /api/mitigate`) & Audit Persistence

Executed via Chromium Mitigation Controls (`ui-target-pod`) and API verification (`api-mit-pod`), backed by `logs/mitigation_audit.jsonl`:

- **`QUARANTINE_ISOLATE`** (`HTTP 200`, `MITIGATED`, `HIGH`, `rollback_supported: true`): Applied Pod-Scoped `NetworkPolicy` quarantine and forensic freeze simulation; persisted to `logs/mitigation_audit.jsonl`.
- **`QUARANTINE_AND_EVICT`** (`HTTP 200`, `MITIGATED`, `CRITICAL`, `rollback_supported: false`): Applied Pod-Scoped `NetworkPolicy` + SIGKILL/cgroup freeze + Kube-API eviction (`GracePeriod=0s`) simulation; persisted to `logs/mitigation_audit.jsonl`.
- **`ALERT_ONLY`** (`HTTP 200`, `ALERT_LOGGED`, `MEDIUM`): Recorded non-destructive audit entry without isolation or eviction.
- **`Rollback Quarantine`** (`HTTP 200`, `ROLLED_BACK`): Removed quarantine pod labels and deleted pod-scoped `NetworkPolicy` (`ebpf-gnn-quarantine-<pod>`) in simulation; persisted rollback record to `logs/mitigation_audit.jsonl`.

---

## 5. Browser Stability, Mobile Layout & Badge Honesty

- **Repeated Clicks & Reload:** Sequential clicks (`Dirty Pipe` x2 -> `Nginx` -> `ptrace T1055`) stayed sub-10 ms responsive (`alerts` count incremented `7 -> 8 -> 8 -> 9`); full browser reload retained `HEALTH: OK (GNN)` and all `10` persisted alert rows.
- **Mobile Viewport (`375x812`):** `html`/`body` bounding width measured `360px <= 375px` (`0` page horizontal overflow); tapping `#btn-sim-dirty_pipe` on mobile succeeded (`HTTP 200`, `ESCAPED!`, `11` alerts).
- **Evidence Screenshots:** Desktop ([soc_dashboard_desktop.png](assets/soc_dashboard_desktop.png)) and Mobile ([soc_dashboard_mobile.png](assets/soc_dashboard_mobile.png)).
- **Simulation Honesty:** Dashboard never claims real eBPF ringbuf capture or live Kubernetes enforcement on Windows; headers remain `SOURCE: synthetic_simulator` (or `api_ingest`), `K8s: simulation_dry_run`, and `SIMULATOR (Windows)`.

---

## 6. Defects Found & Fixed in This Verification Cycle

1. **Relative Checkpoint Path Dependency (`gnn_engine/inference.py`, `main.py`, `benchmark.py`):** Relative `"gnn_engine/weights/ebpf_gnn_best.pt"` failed when scripts ran outside the repo root CWD. Added `REPO_ROOT`, `DEFAULT_CHECKPOINT_PATH`, and `resolve_checkpoint_path()` so checkpoints always resolve inside the repository clone regardless of working directory.
2. **Optional `pod_name` Bypass on `POST /api/events` (`dashboard/server.py`):** Missing `pod_name` previously silently defaulted to `"ingested-pod"` (`200`). Now requires valid RFC 1123 `pod_name` (`400 Bad Request`).
3. **HTTP Telemetry Source Spoofing Guard (`dashboard/server.py`):** Prevents JSON clients from spoofing `"telemetry_source": "ebpf_kernel"` when host eBPF support is `False`. Also wired repo-root probe paths into `/api/metrics`.
4. **Defensive Numeric Formatting (`dashboard/index.html`):** Guarded `breakout_score` and `mitigation_latency_ms` rendering with `Number(... ?? 0)` against null values.
5. **Regression Suite (`tests/test_e2e_functional_stress.py`):** Added regression assertions for missing `pod_name`, invalid `event_type`, `ebpf_kernel` spoofing prevention, and `test_06_checkpoint_path_resolves_inside_repo_regardless_of_cwd`. Verified **`41 passed in 12.46s`** in an isolated fresh clone of commit `c3c4bf4`.
