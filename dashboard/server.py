"""
eBPF-GNN: Web Security Operations Center (SOC) Server & REST API
Serves real-time interactive provenance graph visualization, live event ingestion,
threat classification, autonomous Kubernetes mitigation, and telemetry metrics.

Security controls:
- Binds to loopback (127.0.0.1) by default
- Enforces 1 MiB request payload limit (413 Payload Too Large)
- Enforces RFC 1123 validation on pod_name / namespace and max event batch size (500)
- Supports Bearer token authentication (EBPF_GNN_API_TOKEN) on mutating endpoints
- Loads PyTorch checkpoints safely with weights_only=True
- Attaches security response headers (nosniff, DENY framing, no-referrer)
"""

from datetime import datetime, timezone
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import threading
import time
import urllib.parse
from typing import Any, Dict, List, Optional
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

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BASE_DIR)
HTML_FILE = os.path.join(BASE_DIR, "index.html")
CHECKPOINT_PATH = os.path.join(ROOT_DIR, "gnn_engine", "weights", "ebpf_gnn_best.pt")
CORPUS_JSON_PATH = os.path.join(ROOT_DIR, "data", "provenance_corpus.json")


def is_valid_k8s_name(value: Any) -> bool:
    return isinstance(value, str) and bool(K8S_NAME_RE.match(value))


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
        self.checkpoint_metrics = self._load_checkpoint_metrics()

    def _load_checkpoint_metrics(self) -> Dict[str, Any]:
        if os.path.exists(CHECKPOINT_PATH):
            try:
                ckpt = torch.load(CHECKPOINT_PATH, map_location="cpu", weights_only=True)
                return ckpt.get("metrics", {})
            except Exception:
                return {}
        return {}

    def format_graph(self, subgraph) -> Dict[str, List[Dict[str, Any]]]:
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

            nodes_data.append({
                "id": n,
                "label": f"{etype[:4]}: {label}",
                "type": etype,
                "is_host_ns": bool(d.get("is_host_ns", False)),
            })

        edges_data = []
        for u, v, d in subgraph.edges(data=True):
            edges_data.append({
                "from": u,
                "to": v,
                "label": d.get("action", "SYSCALL"),
                "bytes": int(d.get("bytes", 0)),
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
            for e in events:
                dag.add_event(e)
            self.total_events_ingested += len(events)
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
                )
                alert_entry = {
                    "id": len(self.alerts) + 1,
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "scenario": scenario,
                    "pod_name": pod_name,
                    "namespace": namespace,
                    "breakout_score": inference_res["breakout_score"],
                    "mitre_id": mitre_info.technique_id,
                    "mitre_name": mitre_info.technique_name,
                    "mitre_tactic": mitre_info.tactic,
                    "mitigation_status": mitigation_res["status"],
                    "policy": mitigation_res["policy"],
                    "execution_mode": mitigation_res["execution_mode"],
                    "mitigation_latency_ms": mitigation_res["mitigation_latency_ms"],
                    "rollback_supported": mitigation_res["rollback_supported"],
                }
                self.alerts.append(alert_entry)
                if len(self.alerts) > 200:
                    self.alerts = self.alerts[-200:]

            telemetry_source = events[-1].telemetry_source if events else "unknown"
            return {
                "scenario": scenario,
                "pod_name": pod_name,
                "namespace": namespace,
                "telemetry_source": telemetry_source,
                "execution_mode": self.mitigator.execution_mode,
                "breakout_score": inference_res["breakout_score"],
                "is_anomalous": inference_res["is_anomalous"],
                "threshold": self.engine.threshold,
                "latency_ms": inference_res["latency_ms"],
                "mitre_id": mitre_info.technique_id if inference_res["is_anomalous"] else None,
                "mitre_name": mitre_info.technique_name if inference_res["is_anomalous"] else None,
                "mitre_tactic": mitre_info.tactic if inference_res["is_anomalous"] else "Normal Operations",
                "high_risk_entities": inference_res["high_risk_entities"],
                "mitigation": mitigation_res,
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

    def _read_json_body(self) -> Dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0")
        length = int(raw_len)
        if length < 0:
            raise ValueError("Negative Content-Length")
        if length > MAX_BODY_BYTES:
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
                "device": STATE.engine.device,
                "threshold": STATE.engine.threshold,
                "k8s_execution_mode": STATE.mitigator.execution_mode,
                "auth_enabled": bool(os.environ.get("EBPF_GNN_API_TOKEN")),
                "ebpf_environment": ebpf_env,
            })

        elif path == "/api/metrics":
            with STATE.lock:
                lats = list(STATE.latencies_ms)
                payload = {
                    "total_simulations": STATE.total_simulations,
                    "total_events_ingested": STATE.total_events_ingested,
                    "anomalies_detected": STATE.anomalies_detected,
                    "active_alerts": len(STATE.alerts),
                    "mean_latency_ms": float(np.mean(lats)) if lats else 0.0,
                    "p95_latency_ms": float(np.percentile(lats, 95)) if lats else 0.0,
                    "checkpoint_metrics": STATE.checkpoint_metrics,
                    "k8s_execution_mode": STATE.mitigator.execution_mode,
                    "ebpf_supported": check_ebpf_environment()["supported"],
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
            self._send_json(401, {"error": "Unauthorized: valid Bearer token required"})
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
                    score = float(body.get("breakout_score", 0.95))
                    result = STATE.mitigator.execute_mitigation(
                        pod_name=pod_name,
                        namespace=namespace,
                        subgraph=None,
                        breakout_score=score,
                        policy_override=policy,
                    )
            self._send_json(200, result)

        elif path == "/api/events":
            raw_events = body.get("events", [])
            if not isinstance(raw_events, list) or len(raw_events) == 0:
                self._send_json(400, {"error": "events non-empty list is required"})
                return
            if len(raw_events) > MAX_EVENTS_PER_BATCH:
                self._send_json(400, {"error": f"Maximum {MAX_EVENTS_PER_BATCH} events per batch"})
                return
            pod_name = body.get("pod_name", "ingested-pod")
            namespace = body.get("namespace", "default")
            if not is_valid_k8s_name(pod_name) or not is_valid_k8s_name(namespace):
                self._send_json(400, {"error": "pod_name and namespace must be valid RFC 1123 Kubernetes names"})
                return
            try:
                sys_events = [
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
                        event_type=EventType(int(ev["event_type"])),
                        sub_type=int(ev.get("sub_type", 0)),
                        target_pid=int(ev.get("target_pid", 0)),
                        bytes_transferred=int(ev.get("bytes_transferred", 0)),
                        comm=str(ev.get("comm", "proc"))[:16],
                        target_path=str(ev.get("target_path", ""))[:128],
                        pod_name=pod_name,
                        telemetry_source=str(ev.get("telemetry_source", "api_ingest")),
                    )
                    for ev in raw_events
                ]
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


def create_server(host: str = HOST, port: int = PORT) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), DashboardHandler)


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
