# SOC Dashboard Redesign & Functional Verification Report — `eBPF-GNN`

**Repository:** `https://github.com/sajeevnetworksolutions-lgtm/ebpf-gnn-container-escape`  
**Live URL Tested:** `http://127.0.0.1:8080/`  
**Environment:** Windows 11 (`Python 3.11.2`, `torch 2.12.0+cpu`), Live Headless Chromium (`1440x900`, `768x1024`, `375x812`)

---

## 1. Visual & Architectural Redesign Summary

Transformed [dashboard/index.html](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/dashboard/index.html) and enriched [dashboard/server.py](file:///C:/Users/91990/.gemini/antigravity/scratch/ebpf-gnn/dashboard/server.py) into an enterprise **Light Mode Only Security Operations Center (SOC)** console with custom `eBPF-GNN` branding:

1. **Crisp Light Mode Security Palette, Custom Logo & Controls:**
   - Designed an enterprise Light Mode Only interface (`--bg-canvas: #f8fafc` canvas, `#ffffff` cards, `#f1f5f9` elevated surfaces, no dark mode) paired with a custom vector `eBPF-GNN` shield + eBPF halo + provenance-graph logo ([ebpf_gnn_logo.svg](assets/ebpf_gnn_logo.svg) + inline SVG favicon), hairline slate borders, custom light selects/inputs/checkboxes, and semantic blue/purple/amber/emerald/crimson indicators.
2. **Enterprise SOC Header & 6 Runtime KPI Cards:**
   - Header displays `eBPF-GNN`, live `HEALTH: OK (GNN)` / `API: UNREACHABLE`, `SOURCE: synthetic_simulator` (or `api_ingest`), `COLLECTOR: SIMULATOR (Windows)`, `K8s: simulation_dry_run`, and `UPDATED` UTC timestamp.
   - Six runtime KPI cards display **Collector Status**, **GNN Inference Latency**, **Threat Status** (`SECURE` / `SUSPICIOUS` / `ESCAPED` / `MITIGATED`), **Active Alerts**, **Detected Attack Events**, and **Mitigation Status**, separating runtime stats from **Offline Static Validation F1 (`100.0%`)** in the System Health strip.
3. **Interactive Provenance DAG Fixes (Root-Cause Resolution):**
   - **Removed broken `$G_t$` raw LaTeX text** in favor of crisp `System Provenance DAG` (`Causal Graph G(V, E)`).
   - **Resolved off-screen/blank graph states** by switching to single-instance `nodesDataset.clear()` / `edgesDataset.clear()` updates followed by `network.stabilize(80)` and `network.fit(...)` auto-centering, plus a zero-dependency interactive SVG fallback, explicit Empty/Loading/Error overlays, `+`/`-`/`Fit`/`Clear` zoom toolbar, 5-color legend, **Node Inspector** (PID, PPID, UID, capabilities, namespace inode), and **Causal Edge & Event Relationships** UTC timeline.
4. **Threat Intelligence, Alert Filtering, Custom Ingest & Policy Controls:**
   - Added MITRE & scenario/pod filtering (`#alert-filter-mitre`, `#alert-filter-search`), expanded `POST /api/events` custom form (`pod_name`, `namespace`, `event_type`, `pid`, `ppid`, `uid`, `comm`, `target_path`, `Host Namespace`, `CAP_SYS_PTRACE`), and dedicated single-click dry-run mitigation controls (`QUARANTINE_ISOLATE`, `QUARANTINE_AND_EVICT`, `ALERT_ONLY`, `ROLLBACK`).

---

## 2. Backend Enhancements & Defects Resolved

| Area | Fix Applied | Verification |
| :--- | :--- | :--- |
| **Rich Graph & Edge Metadata** (`server.py`) | Extended `format_graph()` with `pid`, `ppid`, `uid`, `gid`, `capabilities`, `cap_effective_hex`, `mnt_ns_id`, `path`, `comm`, plus edge `timestamp_iso` & `events_summary`. | Node Inspector & Causal Edge Timeline verified in Chromium; asserted in `test_dashboard_api.py`. |
| **Runtime vs. Static Metrics Separation** (`server.py`) | Added `mitigations_executed`, `last_threat_classification`, `last_mitigation_status`, `last_updated_utc`, `recent_latencies_ms`, and `dataset_samples` across `/api/health` and `/api/metrics`. | System Health section renders live API state & latency bar trace dynamically. |
| **Light Mode Canvas & SVG Logo** (`index.html`, `tests/test_dashboard_api.py`) | Enforced pure Light Mode (`#f8fafc` / `#ffffff`, no dark mode), removed broken `$G_t$` math text, embedded custom vector shield+DAG logo & favicon, auto-centered `network.fit()`, and added SVG fallback. | Verified in Chromium: `38x38` `.brand-logo svg`, light `.dag-stage` & `.audit-terminal`, and `41/41` pytest assertions passing. |
| **Request-In-Flight Protection** (`index.html`) | Locked scenario buttons (`isScenarioRunning`) during fetch to prevent duplicate rapid submissions. | Rapid transitions (`dirty_pipe -> nginx -> clear -> runc_leak`) succeeded cleanly. |
| **Explicit Offline Error Diagnostics** (`index.html`) | Catch blocks update `#badge-health` to `API: UNREACHABLE`, `#sys-api-status` to `UNREACHABLE`, and surface `#error-banner` cleanly without faking health. | Verified via error handling paths (`BAD_POD!` -> `HTTP 400` in `#error-banner`). |

---

## 3. All 8 Scenario Buttons — Chromium Functional Results (`1440x900`)

| Scenario Button | HTTP | Threat Classification | Breakout Score | DAG Nodes / Edges | MITRE Mapping | Alert History Impact |
| :--- | :---: | :--- | :---: | :---: | :--- | :--- |
| **Nginx** | `200` | `SECURE` | `0.0%` | `7 nodes · 6 edges` | `None (Benign)` | `0` alerts / `0` quarantines |
| **Redis** | `200` | `SECURE` | `0.0%` | `4 nodes · 3 edges` | `None (Benign)` | `0` alerts / `0` quarantines |
| **CI/CD Build** | `200` | `SECURE` | `0.0%` | `5 nodes · 4 edges` | `None (Benign)` | `0` alerts / `0` quarantines |
| **Dirty Pipe** | `200` | `MITIGATED` | `100.0%` | `5 nodes · 4 edges` | `T1068` | Alert row added (`vulnerable-web-pod`) |
| **runc Leak** | `200` | `MITIGATED` | `100.0%` | `5 nodes · 4 edges` | `T1611` | Alert row added (`attacker-job-pod`) |
| **CAP_SYS_ADMIN** | `200` | `MITIGATED` | `100.0%` | `6 nodes · 6 edges` | `T1068` | Alert row added (`privileged-agent-pod`) |
| **Docker Sock** | `200` | `MITIGATED` | `100.0%` | `4 nodes · 3 edges` | `T1610` | Alert row added (`monitoring-pod`) |
| **ptrace T1055** | `200` | `MITIGATED` | `100.0%` | `2 nodes · 1 edge` | `T1055` | Alert row added (`debug-pod`) |

---

## 4. Custom Ingestion, Mitigation Policies, Reload & Responsive Browser QA

- **Console & Network Health:** `0` JavaScript console errors and `0` unintended HTTP errors across Desktop (`1440x900`), Tablet (`768x1024`), and Mobile (`375x812`).
- **Alert Filtering & Search:** `#alert-filter-mitre` (`T1611`) and `#alert-filter-search` (`vulnerable`) filtered `#alerts-tbody` accurately and restored all rows on reset.
- **Custom Event Ingestion (`POST /api/events`):**
  - Benign (`ui-nginx-pod`): HTTP `200`, `SECURE` (`2.6%`), `#badge-telemetry` -> `SOURCE: api_ingest`, `#ingest-banner` visible.
  - Attack (`ui-escape-pod`, `SETNS` + Host NS): HTTP `200`, `MITIGATED` (`100.0%`, `T1611`), alert table gained row.
  - Invalid (`BAD_POD!`): HTTP `400`, `#error-banner` rendered RFC 1123 error and dismissed cleanly.
- **Containment Policies (`POST /api/mitigate` on `containment-pod`):** `QUARANTINE_ISOLATE`, `QUARANTINE_AND_EVICT`, `ALERT_ONLY`, and `ROLLBACK` all returned HTTP `200` in `[simulation_dry_run]` mode with accurate `#mitigation-result-box` feedback and audit logging.
- **Reload & Responsive Overflow:** Page reload retained `ONLINE (HTTP 200)` and all `3` persisted alert rows. Tablet (`752.8px <= 768px`) and Mobile (`360px <= 375px`) had **`0` page-level horizontal overflow** while wide alert tables scrolled cleanly inside their card containers.

| Redesigned Light Mode SOC — Desktop (`1440x900`) | Redesigned Light Mode SOC — Mobile (`375x812`) |
| :---: | :---: |
| ![Desktop Light SOC](assets/soc_dashboard_desktop.png) | ![Mobile Light SOC](assets/soc_dashboard_mobile.png) |

---

## 5. Honest Simulation & Verification Scope

- **Browser & API Verified (`PASS`):** Theme, responsiveness, 6 KPIs, DAG controls/inspector, 8 scenario triggers, custom `/api/events`, `/api/mitigate` + rollback, alert filters, reload persistence, and `41/41` `pytest` tests.
- **Simulation Only (`SIMULATED`):** Telemetry originates from `TelemetryGenerator` (`synthetic_simulator`) or `POST /api/events` (`api_ingest`), and Kubernetes actions execute in `simulation_dry_run` mode.
- **Environment Blocked (`BLOCKED`):** Live Linux `>= 5.8` kernel eBPF ringbuf capture and live Kubernetes cluster enforcement remain unverified on Windows 11.
