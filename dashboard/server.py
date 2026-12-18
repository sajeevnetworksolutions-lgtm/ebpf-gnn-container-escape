"""
eBPF-GNN: Web Security Operations Center (SOC) Server & REST API
Serves real-time interactive provenance graph visualization, live event ingestion,
threat classification, autonomous Kubernetes mitigation, and telemetry metrics.

Security controls:
- Binds to loopback (127.0.0.1) by default
- Enforces 1 MiB request payload limit (413 Payload Too Large)
- Enforces RFC 1123 validation on pod_name/namespace, hex validation on container_id,
  and max event batch size (500)
- Per-client sliding-window rate limiter on mutating POST endpoints (429 Too Many Requests)
- Supports Bearer token authentication (EBPF_GNN_API_TOKEN) on mutating endpoints
- Loads PyTorch checkpoints safely with weights_only=True
- Attaches security response headers (nosniff, DENY framing, no-referrer)
"""

from collections import deque
from datetime import datetime, timezone
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import threading
import time
import urllib.parse
from typing import Any, Deque, Dict, List, Optional
import numpy as np
import torch

from daemon.ebpf_collector import check_ebpf_environment
from daemon.events import EventType, SysEvent
from daemon.k8s_mitigation import K8sMitigationController, MitigationPolicy
from daemon.provenance_dag import EntityType, ProvenanceDAG
from daemon.telemetry_generator import TelemetryGenerator
from gnn_engine.inference import BreakoutInferenceEngine


HOST = "127.0.0.1"
PORT = 8080
MAX_BODY_BYTES = 1_048_576  # 1 MiB
MAX_EVENTS_PER_BATCH = 500
K8S_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{12,64}$")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BASE_DIR)
HTML_FILE = os.path.join(BASE_DIR, "index.html")
CHECKPOINT_PATH = os.path.join(ROOT_DIR, "gnn_engine", "weights", "ebpf_gnn_best.pt")
CORPUS_JSON_PATH = os.path.join(ROOT_DIR, "data", "provenance_corpus.json")


def is_valid_k8s_name(value: Any) -> bool:
    return isinstance(value, str) and bool(K8S_NAME_RE.match(value))


def is_valid_container_id(value: Any) -> bool:
    return isinstance(value, str) and bool(CONTAINER_ID_RE.match(value))


class PayloadTooLargeError(ValueError):
    """Raised when Content-Length exceeds MAX_BODY_BYTES."""


class SocRuntimeState:
    """Thread-safe shared state for the SOC REST API and dashboard."""

    def __init__(self, dry_run_mitigation: bool = False):
        self.lock = threading.Lock()
        self.engine = BreakoutInferenceEngine(checkpoint_path=CHECKPOINT_PATH, threshold=0.70)
        self.mitigator = K8sMitigationController(
            dry_run=dry_run_mitigation,
            audit_log_path=os.path.join(ROOT_DIR, "logs", "mitigation_audit.jsonl"),
            verbose=False,
        )
        self.generator = TelemetryGenerator()
        self.live_dag = ProvenanceDAG()
        self.alerts: List[Dict[str, Any]] = []
        self.latencies_ms: List[float] = []
        self.total_simulations = 0
        self.total_events_ingested = 0
        self.anomalies_detected = 0
        self.mitigations_executed = 0
        self.last_threat_classification = "SECURE"
        self.last_mitigation_status = "STANDBY"
        self.last_updated_utc = datetime.now(timezone.utc).isoformat()
        self.checkpoint_metrics = self._load_checkpoint_metrics()
        self.dataset_samples = self._load_dataset_sample_count()
        self.rate_limit_window_s = 10.0
        self.rate_limit_max_requests = int(os.environ.get("EBPF_GNN_RATE_LIMIT", "1000"))
        self._rate_buckets: Dict[str, Deque[float]] = {}

    def _load_checkpoint_metrics(self) -> Dict[str, Any]:
        if os.path.exists(CHECKPOINT_PATH):
            try:
                ckpt = torch.load(CHECKPOINT_PATH, map_location="cpu", weights_only=True)
                return ckpt.get("metrics", {})
            except Exception:
                return {}
        return {}

    def _load_dataset_sample_count(self) -> int:
        if os.path.exists(CORPUS_JSON_PATH):
            try:
                with open(CORPUS_JSON_PATH, "r", encoding="utf-8") as f:
                    return int(json.load(f).get("total_samples", 0))
            except Exception:
                return 0
        return 0

    @staticmethod
    def _decode_capabilities(cap: int) -> List[str]:
        if cap == 0:
            return []
        if cap == 0xFFFFFFFFFFFFFFFF:
            return ["ALL_CAPS (ROOT_FULL)"]
        caps = []
        if cap & 0x0000000000200000:
            caps.append("CAP_SYS_ADMIN")
        if cap & 0x0000000000080000:
            caps.append("CAP_SYS_PTRACE")
        if cap & 0x0000000000001000:
            caps.append("CAP_NET_ADMIN")
        if cap & 0x0000000000000400:
            caps.append("CAP_NET_BIND_SERVICE")
        if cap & 0x0000000000000002:
            caps.append("CAP_DAC_OVERRIDE")
        if not caps:
            caps.append(f"0x{cap:x}")
        return caps

    @staticmethod
    def _ns_to_iso(ts_ns: int) -> str:
        if not ts_ns or ts_ns <= 0:
            return datetime.now(timezone.utc).isoformat()
        try:
            return datetime.fromtimestamp(ts_ns / 1_000_000_000.0, tz=timezone.utc).isoformat()
        except (OSError, OverflowError, ValueError):
            return datetime.now(timezone.utc).isoformat()

    def check_rate_limit(self, client_ip: str) -> bool:
        limit = int(os.environ.get("EBPF_GNN_RATE_LIMIT", str(self.rate_limit_max_requests)))
        if limit <= 0:
            return True
        now = time.monotonic()
        with self.lock:
            q = self._rate_buckets.setdefault(client_ip, deque())
            cutoff = now - self.rate_limit_window_s
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    def format_graph(self, subgraph) -> Dict[str, List[Dict[str, Any]]]:
        if subgraph is None:
            return {"nodes": [], "edges": []}
        nodes_data = []
        for n, d in subgraph.nodes(data=True):
            label = d.get("comm", "") or d.get("path", "") or str(n)
            etype = "PROCESS"
            if d.get("entity_type") == EntityType.FILE:
                etype = "FILE"
            elif d.get("entity_type") == EntityType.NAMESPACE:
                etype = "NAMESPACE"
            elif d.get("entity_type") == EntityType.SOCKET:
                etype = "SOCKET"

            cap_val = int(d.get("cap_effective", 0) or 0)
            nodes_data.append({
                "id": n,
                "label": f"{etype[:4]}: {label}",
                "raw_label": label,
                "type": etype,
                "is_host_ns": bool(d.get("is_host_ns", False)),
                "pid": d.get("pid"),
                "ppid": d.get("ppid"),
                "uid": d.get("uid"),
                "gid": d.get("gid"),
                "cap_effective_hex": f"0x{cap_val:x}",
                "capabilities": self._decode_capabilities(cap_val),
                "mnt_ns_id": d.get("mnt_ns_id"),
                "comm": d.get("comm", ""),
                "path": d.get("path", ""),
                "pod_name": d.get("pod_name", ""),
                "created_ts": d.get("created_ts", 0),
                "last_active_ts": d.get("last_active_ts", 0),
            })

        edges_data = []
        for u, v, d in subgraph.edges(data=True):
            ts_ns = int(d.get("timestamp_ns", 0) or 0)
            ev_type = d.get("event_type")
            ev_name = ev_type.name if hasattr(ev_type, "name") else str(ev_type or d.get("action", "SYSCALL"))
            edges_data.append({
                "from": u,
                "to": v,
                "label": d.get("action", "SYSCALL"),
                "event_type": ev_name,
                "bytes": int(d.get("bytes", 0)),
                "count": int(d.get("count", 1)),
                "duration_ns": int(d.get("duration_ns", 0)),
                "timestamp_ns": ts_ns,
                "timestamp_iso": self._ns_to_iso(ts_ns),
            })

        return {"nodes": nodes_data, "edges": edges_data}

    def evaluate_events(
        self,
        events: List[SysEvent],
        pod_name: str,
        namespace: str = "production",
        scenario: str = "live_stream",
        persistent_dag: bool = False,
    ) -> Dict[str, Any]:
        with self.lock:
            dag = self.live_dag if persistent_dag else ProvenanceDAG()
            added_count = 0
            duplicate_count = 0
            for e in events:
                if dag.add_event(e):
                    added_count += 1
                else:
                    duplicate_count += 1
            self.total_events_ingested += added_count
            self.total_simulations += 1

            root_pid = events[-1].pid
            subgraph = dag.extract_causal_subgraph(root_pid)
            inference_res = self.engine.predict_subgraph(subgraph)
            self.latencies_ms.append(inference_res["latency_ms"])
            if len(self.latencies_ms) > 500:
                self.latencies_ms = self.latencies_ms[-500:]

            mitre_info = self.mitigator.classify_mitre_threat(subgraph)
            mitigation_res = None

            if inference_res["is_anomalous"]:
                self.anomalies_detected += 1
                mitigation_res = self.mitigator.execute_mitigation(
                    pod_name=pod_name,
                    namespace=namespace,
                    subgraph=subgraph,
                    breakout_score=inference_res["breakout_score"],
                    container_id=events[-1].container_id,
                )
                if mitigation_res["status"] == "MITIGATED":
                    self.mitigations_executed += 1
                    threat_class = "MITIGATED"
                else:
                    threat_class = "ESCAPED"
                self.last_mitigation_status = mitigation_res["status"]
                alert_entry = {
                    "id": len(self.alerts) + 1,
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "scenario": scenario,
                    "pod_name": pod_name,
                    "namespace": namespace,
                    "container_id": events[-1].container_id or "",
                    "breakout_score": inference_res["breakout_score"],
                    "threat_classification": threat_class,
                    "mitre_id": mitre_info.technique_id,
                    "mitre_name": mitre_info.technique_name,
                    "mitre_tactic": mitre_info.tactic,
                    "severity": mitigation_res["severity"],
                    "mitigation_status": mitigation_res["status"],
                    "policy": mitigation_res["policy"],
                    "execution_mode": mitigation_res["execution_mode"],
                    "mitigation_latency_ms": mitigation_res["mitigation_latency_ms"],
                    "rollback_supported": mitigation_res["rollback_supported"],
                }
                self.alerts.append(alert_entry)
                if len(self.alerts) > 200:
                    self.alerts = self.alerts[-200:]
            else:
                threat_class = "SUSPICIOUS" if inference_res["breakout_score"] >= 0.45 else "SECURE"

            now_iso = datetime.now(timezone.utc).isoformat()
            self.last_threat_classification = threat_class
            self.last_updated_utc = now_iso

            events_summary = [
                {
                    "pid": int(e.pid),
                    "ppid": int(e.ppid),
                    "uid": int(e.uid),
                    "event_type": e.event_type.name if hasattr(e.event_type, "name") else str(e.event_type),
                    "comm": e.comm,
                    "target_path": e.target_path,
                    "mnt_ns_id": int(e.mnt_ns_id),
                    "is_host_ns": bool(e.mnt_ns_id == dag.host_ns_id or e.is_host_ns),
                    "capabilities": self._decode_capabilities(int(e.cap_effective)),
                    "timestamp_iso": self._ns_to_iso(int(e.timestamp_ns)),
                }
                for e in events[-12:]
            ]

            telemetry_source = events[-1].telemetry_source if events else "unknown"
            return {
                "scenario": scenario,
                "pod_name": pod_name,
                "namespace": namespace,
                "timestamp_utc": now_iso,
                "telemetry_source": telemetry_source,
                "execution_mode": self.mitigator.execution_mode,
                "events_received": len(events),
                "events_added": added_count,
                "duplicates_skipped": duplicate_count,
                "breakout_score": inference_res["breakout_score"],
                "is_anomalous": inference_res["is_anomalous"],
                "threat_classification": threat_class,
                "threshold": self.engine.threshold,
                "latency_ms": inference_res["latency_ms"],
                "mitre_id": mitre_info.technique_id if inference_res["is_anomalous"] else None,
                "mitre_name": mitre_info.technique_name if inference_res["is_anomalous"] else None,
                "mitre_tactic": mitre_info.tactic if inference_res["is_anomalous"] else "Normal Operations",
                "high_risk_entities": inference_res["high_risk_entities"],
                "mitigation": mitigation_res,
                "events_summary": events_summary,
                "graph": self.format_graph(subgraph),
            }


STATE = SocRuntimeState()


class DashboardHandler(BaseHTTPRequestHandler):
    def _send_security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def _send_json(self, status_code: int, payload: Dict[str, Any]):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _is_authorized(self) -> bool:
        configured_token: Optional[str] = os.environ.get("EBPF_GNN_API_TOKEN")
        if not configured_token:
            return True
        auth_header = self.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return False
        supplied = auth_header[7:]
        return hmac.compare_digest(supplied, configured_token)

    def _drain_request_body(self, max_drain: int = 4 * MAX_BODY_BYTES):
        """Drains modest unread POST bodies so TCP clients read 401/413/429 cleanly without RST."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except (TypeError, ValueError):
            length = 0
        if 0 < length <= max_drain:
            remaining = length
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    break
                remaining -= len(chunk)
        self.close_connection = True

    def _read_json_body(self) -> Dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0")
        length = int(raw_len)
        if length < 0:
            raise ValueError("Negative Content-Length")
        if length > MAX_BODY_BYTES:
            self._drain_request_body()
            raise PayloadTooLargeError(f"Payload size {length} exceeds {MAX_BODY_BYTES} bytes limit")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("JSON payload must be an object")
        return parsed

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path in {"/", "/index.html"}:
            with open(HTML_FILE, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self._send_security_headers()
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        elif path == "/api/health":
            ebpf_env = check_ebpf_environment(
                bpf_obj_path=os.path.join(ROOT_DIR, "ebpf", "probes.bpf.o"),
                shim_path=os.path.join(ROOT_DIR, "ebpf", "libebpf_collector.so"),
            )
            self._send_json(200, {
                "status": "ok",
                "model_loaded": os.path.exists(CHECKPOINT_PATH),
                "checkpoint_path": "gnn_engine/weights/ebpf_gnn_best.pt",
                "dataset_loaded": os.path.exists(CORPUS_JSON_PATH),
                "dataset_samples": STATE.dataset_samples,
                "device": STATE.engine.device,
                "threshold": STATE.engine.threshold,
                "k8s_execution_mode": STATE.mitigator.execution_mode,
                "auth_enabled": bool(os.environ.get("EBPF_GNN_API_TOKEN")),
                "last_updated_utc": STATE.last_updated_utc,
                "ebpf_environment": ebpf_env,
            })

        elif path == "/api/metrics":
            with STATE.lock:
                lats = list(STATE.latencies_ms)
                payload = {
                    "total_simulations": STATE.total_simulations,
                    "total_events_ingested": STATE.total_events_ingested,
                    "anomalies_detected": STATE.anomalies_detected,
                    "mitigations_executed": STATE.mitigations_executed,
                    "active_alerts": len(STATE.alerts),
                    "last_threat_classification": STATE.last_threat_classification,
                    "last_mitigation_status": STATE.last_mitigation_status,
                    "last_updated_utc": STATE.last_updated_utc,
                    "mean_latency_ms": float(np.mean(lats)) if lats else 0.0,
                    "p95_latency_ms": float(np.percentile(lats, 95)) if lats else 0.0,
                    "recent_latencies_ms": lats[-12:],
                    "checkpoint_metrics": STATE.checkpoint_metrics,
                    "dataset_samples": STATE.dataset_samples,
                    "k8s_execution_mode": STATE.mitigator.execution_mode,
                    "ebpf_supported": check_ebpf_environment(
                        bpf_obj_path=os.path.join(ROOT_DIR, "ebpf", "probes.bpf.o"),
                        shim_path=os.path.join(ROOT_DIR, "ebpf", "libebpf_collector.so"),
                    )["supported"],
                }
            self._send_json(200, payload)

        elif path == "/api/alerts":
            with STATE.lock:
                alerts_copy = list(reversed(STATE.alerts))
                audit_copy = list(reversed(STATE.mitigator.audit_history[-50:]))
            self._send_json(200, {
                "count": len(alerts_copy),
                "alerts": alerts_copy,
                "audit_history": audit_copy,
            })

        elif path == "/api/dataset":
            if not os.path.exists(CORPUS_JSON_PATH):
                self._send_json(404, {"error": "provenance_corpus.json not found"})
                return
            with open(CORPUS_JSON_PATH, "r", encoding="utf-8") as f:
                corpus = json.load(f)
            self._send_json(200, {
                "metadata": corpus.get("metadata", {}),
                "total_samples": corpus.get("total_samples", 0),
            })

        elif path == "/api/simulate":
            scenario = query.get("scenario", ["nginx"])[0]
            scenario_map = {
                "nginx": (STATE.generator.generate_nginx_workload, "web-frontend-pod"),
                "redis": (STATE.generator.generate_redis_workload, "redis-cache-pod"),
                "cicd": (STATE.generator.generate_cron_build_workload, "ci-runner-pod"),
                "dirty_pipe": (STATE.generator.generate_dirty_pipe_exploit, "vulnerable-web-pod"),
                "runc_leak": (STATE.generator.generate_runc_breakout_exploit, "attacker-job-pod"),
                "cgroup_esc": (STATE.generator.generate_cap_sys_admin_release_agent_exploit, "privileged-agent-pod"),
                "docker_sock": (STATE.generator.generate_docker_sock_exploit, "monitoring-pod"),
                "ptrace": (STATE.generator.generate_ptrace_injection_exploit, "debug-pod"),
            }
            if scenario not in scenario_map:
                self._send_json(400, {"error": f"Unknown scenario '{scenario}'", "supported": list(scenario_map.keys())})
                return

            gen_fn, pod_name = scenario_map[scenario]
            events = gen_fn()
            payload = STATE.evaluate_events(events, pod_name=pod_name, scenario=scenario, persistent_dag=False)
            self._send_json(200, payload)

        else:
            self._send_json(404, {"error": "Endpoint not found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if not self._is_authorized():
            self._drain_request_body()
            self._send_json(401, {"error": "Unauthorized: valid Bearer token required"})
            return

        client_ip = self.client_address[0] if self.client_address else "unknown"
        if not STATE.check_rate_limit(client_ip):
            self._drain_request_body()
            self._send_json(429, {"error": "Rate limit exceeded; slow down mutating requests"})
            return

        try:
            body = self._read_json_body()
        except PayloadTooLargeError as exc:
            self._send_json(413, {"error": str(exc)})
            return
        except Exception as exc:
            self._send_json(400, {"error": f"Invalid JSON body: {exc}"})
            return

        if path == "/api/mitigate":
            pod_name = body.get("pod_name")
            namespace = body.get("namespace", "production")
            action = body.get("action", "mitigate")
            if not is_valid_k8s_name(pod_name) or not is_valid_k8s_name(namespace):
                self._send_json(400, {"error": "pod_name and namespace must be valid RFC 1123 Kubernetes names"})
                return
            if action not in {"mitigate", "rollback"}:
                self._send_json(400, {"error": "action must be 'mitigate' or 'rollback'"})
                return

            with STATE.lock:
                if action == "rollback":
                    result = STATE.mitigator.rollback_mitigation(pod_name=pod_name, namespace=namespace)
                else:
                    policy_name = body.get("policy")
                    try:
                        policy = MitigationPolicy(policy_name) if policy_name else None
                    except ValueError:
                        self._send_json(400, {"error": f"Invalid policy '{policy_name}'"})
                        return
                    try:
                        score = float(body.get("breakout_score", 0.95))
                    except (TypeError, ValueError):
                        self._send_json(400, {"error": "breakout_score must be a numeric value in [0.0, 1.0]"})
                        return
                    if not (0.0 <= score <= 1.0):
                        self._send_json(400, {"error": "breakout_score must be between 0.0 and 1.0"})
                        return
                    result = STATE.mitigator.execute_mitigation(
                        pod_name=pod_name,
                        namespace=namespace,
                        subgraph=None,
                        breakout_score=score,
                        policy_override=policy,
                    )
                    if result.get("status") == "MITIGATED":
                        STATE.mitigations_executed += 1
                STATE.last_mitigation_status = result.get("status", STATE.last_mitigation_status)
                STATE.last_updated_utc = datetime.now(timezone.utc).isoformat()
            self._send_json(200, result)

        elif path == "/api/events":
            raw_events = body.get("events", [])
            if not isinstance(raw_events, list) or len(raw_events) == 0:
                self._send_json(400, {"error": "events non-empty list is required"})
                return
            if len(raw_events) > MAX_EVENTS_PER_BATCH:
                self._send_json(400, {"error": f"Maximum {MAX_EVENTS_PER_BATCH} events per batch"})
                return
            pod_name = body.get("pod_name")
            namespace = body.get("namespace", "default")
            if not pod_name or not is_valid_k8s_name(pod_name) or not is_valid_k8s_name(namespace):
                self._send_json(400, {"error": "pod_name is required and pod_name/namespace must be valid RFC 1123 Kubernetes names"})
                return

            container_id = body.get("container_id")
            if container_id is not None and not is_valid_container_id(container_id):
                self._send_json(400, {"error": "container_id must be a 12-64 char lowercase hex string"})
                return

            try:
                sys_events = []
                for ev in raw_events:
                    if not isinstance(ev, dict):
                        raise TypeError("each event must be a JSON object")
                    ev_cid = ev.get("container_id", container_id)
                    if ev_cid is not None and not is_valid_container_id(ev_cid):
                        raise ValueError("event container_id must be 12-64 lowercase hex chars")
                    ev_type_val = int(ev["event_type"])
                    if ev_type_val not in EventType._value2member_map_:
                        raise ValueError(f"unsupported event_type {ev_type_val}")
                    sys_events.append(
                        SysEvent(
                            timestamp_ns=int(ev.get("timestamp_ns", time.time_ns())),
                            pid=int(ev["pid"]),
                            tgid=int(ev.get("tgid", ev["pid"])),
                            ppid=int(ev.get("ppid", 1)),
                            uid=int(ev.get("uid", 1000)),
                            gid=int(ev.get("gid", 1000)),
                            cap_effective=int(ev.get("cap_effective", 0)),
                            mnt_ns_id=int(ev.get("mnt_ns_id", 4026532001)),
                            pid_ns_id=int(ev.get("pid_ns_id", 4026532001)),
                            net_ns_id=int(ev.get("net_ns_id", 4026532001)),
                            event_type=EventType(ev_type_val),
                            sub_type=int(ev.get("sub_type", 0)),
                            target_pid=int(ev.get("target_pid", 0)),
                            bytes_transferred=int(ev.get("bytes_transferred", 0)),
                            comm=str(ev.get("comm", "proc"))[:16],
                            target_path=str(ev.get("target_path", ""))[:128],
                            container_id=ev_cid,
                            pod_name=pod_name,
                            telemetry_source=(
                                str(ev.get("telemetry_source", "api_ingest"))
                                if str(ev.get("telemetry_source", "api_ingest")) in {"api_ingest", "synthetic_simulator"}
                                or check_ebpf_environment(
                                    bpf_obj_path=os.path.join(ROOT_DIR, "ebpf", "probes.bpf.o"),
                                    shim_path=os.path.join(ROOT_DIR, "ebpf", "libebpf_collector.so"),
                                )["supported"]
                                else "api_ingest"
                            ),
                        )
                    )
            except (KeyError, ValueError, TypeError) as exc:
                self._send_json(400, {"error": f"Invalid event payload: {exc}"})
                return

            payload = STATE.evaluate_events(
                sys_events, pod_name=pod_name, namespace=namespace, scenario="api_ingest", persistent_dag=True
            )
            self._send_json(200, payload)

        else:
            self._send_json(404, {"error": "Endpoint not found"})

    def log_message(self, format, *args):
        pass


class ConcurrentSocHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer configured with larger accept backlog for concurrent SOC load."""

    request_queue_size = 128
    daemon_threads = True
    allow_reuse_address = True


def create_server(host: str = HOST, port: int = PORT) -> ThreadingHTTPServer:
    return ConcurrentSocHTTPServer((host, port), DashboardHandler)


def run_dashboard_server(host: str = HOST, port: int = PORT):
    server = create_server(host=host, port=port)
    print(f"[+] eBPF-GNN SOC Dashboard running at http://{host}:{port}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Stopping dashboard server...")
        server.server_close()


if __name__ == "__main__":
    run_dashboard_server()
