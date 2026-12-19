"""
eBPF-GNN: Enterprise Security Operations Center (SOC) Server & REST API
Serves real-time interactive provenance graph visualization, live event ingestion,
threat classification, autonomous Kubernetes mitigation, telemetry metrics,
and full enterprise RBAC authentication.

Security controls:
- Binds to loopback (127.0.0.1) by default
- Fail-closed session + Argon2id RBAC authentication (4 roles: super_admin,
  security_admin, security_analyst, viewer) backed by SQLite
- HttpOnly, SameSite=Strict session cookies (storing only HMAC hashes server-side)
- Double-submit X-CSRF-Token verification on cookie-authenticated mutations
- Per-IP login rate limiting & progressive account brute-force lockout
- Enforces 1 MiB request payload limit (413 Payload Too Large)
- Enforces RFC 1123 validation on pod_name/namespace, hex validation on container_id,
  and max event batch size (500)
- Per-client sliding-window rate limiter on mutating POST endpoints (429 Too Many Requests)
- Optional Bearer token authentication (EBPF_GNN_API_TOKEN) for headless service clients
- Loads PyTorch checkpoints safely with weights_only=True
- Attaches strict security response headers (CSP, nosniff, DENY framing, no-referrer)
"""

from collections import deque
from datetime import datetime, timezone
import hmac
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import re
import secrets
import threading
import time
import urllib.parse
from typing import Any, Deque, Dict, List, Optional, Tuple
import numpy as np
import torch

from daemon.ebpf_collector import check_ebpf_environment
from daemon.events import EventType, SysEvent
from daemon.k8s_mitigation import K8sMitigationController, MitigationPolicy
from daemon.provenance_dag import EntityType, ProvenanceDAG
from daemon.telemetry_generator import TelemetryGenerator
from dashboard.auth import AuthError, AuthManager, ROLE_LABELS, VALID_ROLES
from gnn_engine.inference import BreakoutInferenceEngine


HOST = "127.0.0.1"
PORT = 8080
MAX_BODY_BYTES = 1_048_576  # 1 MiB
MAX_EVENTS_PER_BATCH = 500
K8S_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{12,64}$")
INCIDENT_STATUSES = ("NEW", "INVESTIGATING", "CONTAINED", "RESOLVED", "FALSE_POSITIVE")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BASE_DIR)
HTML_FILE = os.path.join(BASE_DIR, "index.html")
CHECKPOINT_PATH = os.path.join(ROOT_DIR, "gnn_engine", "weights", "ebpf_gnn_best.pt")
V3_CHECKPOINT_PATH = os.path.join(ROOT_DIR, "gnn_engine", "weights", "ebpf_gnn_v3_causal.pt")
CORPUS_JSON_PATH = os.path.join(ROOT_DIR, "data", "provenance_corpus.json")
V3_CORPUS_JSON_PATH = os.path.join(ROOT_DIR, "data", "provenance_corpus_v3_challenge.json")


def is_valid_k8s_name(value: Any) -> bool:
    return isinstance(value, str) and bool(K8S_NAME_RE.match(value))


def is_valid_container_id(value: Any) -> bool:
    return isinstance(value, str) and bool(CONTAINER_ID_RE.match(value))


class PayloadTooLargeError(ValueError):
    """Raised when Content-Length exceeds MAX_BODY_BYTES."""


class SocRuntimeState:
    """Thread-safe shared state for the SOC REST API, RBAC store, and dashboard."""

    def __init__(
        self,
        dry_run_mitigation: bool = False,
        auth_db_path: Optional[str] = None,
        session_ttl_seconds: Optional[int] = None,
    ):
        self.lock = threading.Lock()
        self.engine = BreakoutInferenceEngine(checkpoint_path=CHECKPOINT_PATH, threshold=0.70)
        self.mitigator = K8sMitigationController(
            dry_run=dry_run_mitigation,
            audit_log_path=os.path.join(ROOT_DIR, "logs", "mitigation_audit.jsonl"),
            verbose=False,
        )
        self.generator = TelemetryGenerator()
        self.live_dag = ProvenanceDAG()
        self.auth = AuthManager(db_path=auth_db_path, session_ttl_seconds=session_ttl_seconds)
        self.alerts: List[Dict[str, Any]] = []
        self.latencies_ms: List[float] = []
        self.total_simulations = 0
        self.total_events_ingested = 0
        self.anomalies_detected = 0
        self.mitigations_executed = 0
        self.last_threat_classification = "SECURE"
        self.last_mitigation_status = "STANDBY"
        self.last_updated_utc = datetime.now(timezone.utc).isoformat()
        self.checkpoint_metrics = self._load_checkpoint_metrics(CHECKPOINT_PATH)
        self.v3_checkpoint_info = self._load_v3_checkpoint_info()
        self.dataset_samples = self._load_dataset_sample_count(CORPUS_JSON_PATH)
        self.v3_dataset_samples = self._load_dataset_sample_count(V3_CORPUS_JSON_PATH)
        self.rate_limit_window_s = 10.0
        self.rate_limit_max_requests = int(os.environ.get("EBPF_GNN_RATE_LIMIT", "1000"))
        self._rate_buckets: Dict[str, Deque[float]] = {}

    def configure_auth(
        self,
        auth_db_path: Optional[str] = None,
        session_ttl_seconds: Optional[int] = None,
    ) -> None:
        self.auth = AuthManager(db_path=auth_db_path, session_ttl_seconds=session_ttl_seconds)

    def _load_checkpoint_metrics(self, path: str) -> Dict[str, Any]:
        if os.path.exists(path):
            try:
                ckpt = torch.load(path, map_location="cpu", weights_only=True)
                return ckpt.get("metrics", {})
            except Exception:
                return {}
        return {}

    def _load_v3_checkpoint_info(self) -> Dict[str, Any]:
        if os.path.exists(V3_CHECKPOINT_PATH):
            try:
                ckpt = torch.load(V3_CHECKPOINT_PATH, map_location="cpu", weights_only=True)
                return {
                    "loaded": True,
                    "path": "gnn_engine/weights/ebpf_gnn_v3_causal.pt",
                    "version": ckpt.get("version", "v3.0-causal-bidirectional"),
                    "node_in_dim": ckpt.get("node_in_dim", 16),
                    "edge_in_dim": ckpt.get("edge_in_dim", 14),
                    "bidirectional": bool(ckpt.get("bidirectional", True)),
                    "threshold": ckpt.get("threshold", 0.50),
                    "test_metrics": ckpt.get("test_metrics", {}),
                }
            except Exception:
                return {"loaded": False}
        return {"loaded": False}

    def _load_dataset_sample_count(self, path: str) -> int:
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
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
            cutoff = now - self.rate_limit_window_s
            if len(self._rate_buckets) > 4096:
                stale = [ip for ip, b in self._rate_buckets.items() if not b or b[-1] < cutoff]
                for ip in stale:
                    self._rate_buckets.pop(ip, None)
            q = self._rate_buckets.setdefault(client_ip, deque())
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
        actor_username: str = "system",
        actor_role: str = "system",
        actor_permissions: Optional[List[str]] = None,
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
                auto_policy = os.environ.get("EBPF_GNN_AUTO_MITIGATION", "1").strip().lower() not in {
                    "0", "false", "no", "off"
                }
                if auto_policy:
                    mitigation_res = self.mitigator.execute_mitigation(
                        pod_name=pod_name,
                        namespace=namespace,
                        subgraph=subgraph,
                        breakout_score=inference_res["breakout_score"],
                        container_id=events[-1].container_id,
                        actor_role=actor_role,
                        actor_permissions=actor_permissions if actor_permissions is not None else [],
                        require_authorization=True,
                    )
                else:
                    policy_rec = self.mitigator.select_policy(mitre_info, inference_res["breakout_score"])
                    mitigation_res = {
                        "status": "PENDING_ADMIN_APPROVAL",
                        "severity": self.mitigator._map_severity(policy_rec),
                        "policy": policy_rec.value,
                        "execution_mode": self.mitigator.execution_mode,
                        "enforced_on_cluster": False,
                        "mitigation_latency_ms": 0.0,
                        "rollback_supported": False,
                        "actions_taken": ["Autonomous containment disabled by policy; queued for administrator approval"],
                    }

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
                    "investigation_status": "CONTAINED" if mitigation_res["status"] == "MITIGATED" else "NEW",
                    "analyst_notes": "",
                    "assigned_to": actor_username,
                    "high_risk_entities": inference_res["high_risk_entities"],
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
    COOKIE_NAME = "ebpf_gnn_sid"

    def _client_ip(self) -> str:
        peer = self.client_address[0] if self.client_address else "unknown"
        trusted_raw = os.environ.get("EBPF_GNN_TRUSTED_PROXIES", "")
        if trusted_raw and peer != "unknown":
            trusted = {item.strip() for item in trusted_raw.split(",") if item.strip()}
            if peer in trusted:
                xff = self.headers.get("X-Forwarded-For", "")
                if xff:
                    candidate = xff.split(",")[0].strip()
                    try:
                        ipaddress.ip_address(candidate)
                        return candidate
                    except ValueError:
                        pass
        return peer

    def _send_security_headers(self, is_html: bool = False, csp_nonce: Optional[str] = None):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if is_html:
            script_nonce = f"'nonce-{csp_nonce}' " if csp_nonce else ""
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; "
                f"script-src 'self' {script_nonce}https://unpkg.com; "
                "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                "font-src 'self' https://fonts.gstatic.com data:; "
                "img-src 'self' data:; "
                "connect-src 'self'; "
                "frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
            )

    def _build_session_cookie(self, token: str, max_age: int) -> str:
        parts = [
            f"{self.COOKIE_NAME}={token}",
            "HttpOnly",
            "SameSite=Strict",
            "Path=/",
            f"Max-Age={max(0, int(max_age))}",
        ]
        is_https = (
            os.environ.get("EBPF_GNN_COOKIE_SECURE") == "1"
            or self.headers.get("X-Forwarded-Proto", "").lower() == "https"
        )
        if is_https:
            parts.append("Secure")
        return "; ".join(parts)

    def _send_json(self, status_code: int, payload: Dict[str, Any], extra_cookies: Optional[List[str]] = None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers(is_html=False)
        for ck in extra_cookies or []:
            self.send_header("Set-Cookie", ck)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _get_session_cookie(self) -> str:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return ""
        c = SimpleCookie()
        try:
            c.load(raw_cookie)
        except Exception:
            return ""
        morsel = c.get(self.COOKIE_NAME)
        return morsel.value if morsel else ""

    def _authenticate_request(self, verify_csrf: bool = False) -> Tuple[Optional[Dict[str, Any]], bool]:
        """
        Authenticates request via EBPF_GNN_API_TOKEN Bearer header (when configured)
        or via HttpOnly SQLite-backed session cookie.
        Returns (user_dict, is_service_bearer). Raises AuthError on invalid/missing CSRF.
        """
        auth_header = self.headers.get("Authorization", "")
        configured_token: Optional[str] = os.environ.get("EBPF_GNN_API_TOKEN")
        if auth_header.startswith("Bearer "):
            supplied = auth_header[7:]
            if configured_token and hmac.compare_digest(supplied, configured_token):
                return (
                    {
                        "id": 0,
                        "username": "api-service-account",
                        "email": "service@ebpf-gnn.local",
                        "full_name": "Headless API Service Account",
                        "role": "security_admin",
                        "role_label": ROLE_LABELS["security_admin"],
                        "is_active": True,
                        "permissions": ["soc:read", "soc:simulate", "soc:ingest", "soc:triage", "soc:mitigate", "audit:read"],
                    },
                    True,
                )
            raise AuthError("Unauthorized: invalid Bearer token", 401)

        # If EBPF_GNN_API_TOKEN is set and caller provided neither valid cookie nor valid Bearer, fail 401
        raw_sid = self._get_session_cookie()
        if not raw_sid:
            raise AuthError("Unauthorized: authentication required", 401)

        user = STATE.auth.validate_session(raw_sid)
        if user is None:
            raise AuthError("Unauthorized: session expired or invalid", 401)

        if verify_csrf:
            supplied_csrf = self.headers.get("X-CSRF-Token", "")
            expected_csrf = user.get("csrf_token", "")
            if not supplied_csrf or not expected_csrf or not hmac.compare_digest(supplied_csrf, expected_csrf):
                STATE.auth.log_security_event(
                    actor_username=user["username"],
                    actor_user_id=user["id"],
                    actor_role=user["role"],
                    action="CSRF_REJECTED",
                    status="DENIED",
                    target=self.path,
                    ip_address=self._client_ip(),
                )
                raise AuthError("Forbidden: missing or invalid CSRF token", 403)

        return user, False

    def _require_access(self, permission: str, verify_csrf: bool = False) -> Optional[Dict[str, Any]]:
        try:
            user, _ = self._authenticate_request(verify_csrf=verify_csrf)
            STATE.auth.require_permission(user, permission)
            return user
        except AuthError as exc:
            if verify_csrf or self.command == "POST":
                self._drain_request_body()
            self._send_json(exc.status_code, {"error": exc.message})
            return None

    def _drain_request_body(self, max_drain: int = 4 * MAX_BODY_BYTES):
        """Drains modest unread POST bodies so TCP clients read 401/403/413/429 cleanly."""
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
            csp_nonce = secrets.token_urlsafe(16)
            with open(HTML_FILE, "rb") as f:
                content = f.read()
            content = content.replace(b"<script>", f'<script nonce="{csp_nonce}">'.encode("utf-8"), 1)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers(is_html=True, csp_nonce=csp_nonce)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
            return

        if path == "/api/health":
            is_authenticated = False
            try:
                user, _ = self._authenticate_request(verify_csrf=False)
                is_authenticated = user is not None
            except AuthError:
                is_authenticated = False

            health_payload: Dict[str, Any] = {
                "status": "ok",
                "auth_required": True,
                "needs_initial_setup": STATE.auth.needs_initial_setup(),
            }
            if is_authenticated:
                ebpf_env = check_ebpf_environment(
                    bpf_obj_path=os.path.join(ROOT_DIR, "ebpf", "probes.bpf.o"),
                    shim_path=os.path.join(ROOT_DIR, "ebpf", "libebpf_collector.so"),
                )
                health_payload.update({
                    "model_loaded": os.path.exists(CHECKPOINT_PATH),
                    "checkpoint_path": "gnn_engine/weights/ebpf_gnn_best.pt",
                    "v3_model_loaded": STATE.v3_checkpoint_info.get("loaded", False),
                    "v3_checkpoint": STATE.v3_checkpoint_info,
                    "dataset_loaded": os.path.exists(CORPUS_JSON_PATH),
                    "dataset_samples": STATE.dataset_samples,
                    "v3_dataset_samples": STATE.v3_dataset_samples,
                    "device": STATE.engine.device,
                    "threshold": STATE.engine.threshold,
                    "k8s_execution_mode": STATE.mitigator.execution_mode,
                    "auth_enabled": True,
                    "bearer_token_configured": bool(os.environ.get("EBPF_GNN_API_TOKEN")),
                    "last_updated_utc": STATE.last_updated_utc,
                    "ebpf_environment": ebpf_env,
                })
            self._send_json(200, health_payload)
            return

        if path == "/api/auth/me":
            try:
                user, _ = self._authenticate_request(verify_csrf=False)
                self._send_json(200, {
                    "authenticated": True,
                    "user": {k: v for k, v in user.items() if k != "csrf_token"},
                    "csrf_token": user.get("csrf_token", ""),
                    "session_expires_utc": user.get("session_expires_utc"),
                })
            except AuthError as exc:
                self._send_json(exc.status_code, {"authenticated": False, "error": exc.message})
            return

        if path == "/api/metrics":
            user = self._require_access("soc:read")
            if user is None:
                return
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
                    "v3_checkpoint_info": STATE.v3_checkpoint_info,
                    "dataset_samples": STATE.dataset_samples,
                    "v3_dataset_samples": STATE.v3_dataset_samples,
                    "k8s_execution_mode": STATE.mitigator.execution_mode,
                    "ebpf_supported": check_ebpf_environment(
                        bpf_obj_path=os.path.join(ROOT_DIR, "ebpf", "probes.bpf.o"),
                        shim_path=os.path.join(ROOT_DIR, "ebpf", "libebpf_collector.so"),
                    )["supported"],
                }
            self._send_json(200, payload)
            return

        if path == "/api/alerts":
            user = self._require_access("soc:read")
            if user is None:
                return
            with STATE.lock:
                alerts_copy = list(reversed(STATE.alerts))
                audit_copy = list(reversed(STATE.mitigator.audit_history[-50:]))
            self._send_json(200, {
                "count": len(alerts_copy),
                "alerts": alerts_copy,
                "audit_history": audit_copy,
            })
            return

        if path == "/api/incidents":
            user = self._require_access("soc:read")
            if user is None:
                return
            with STATE.lock:
                incidents = list(reversed(STATE.alerts))
            self._send_json(200, {"count": len(incidents), "incidents": incidents})
            return

        if path == "/api/dataset":
            user = self._require_access("soc:read")
            if user is None:
                return
            if not os.path.exists(CORPUS_JSON_PATH):
                self._send_json(404, {"error": "provenance_corpus.json not found"})
                return
            with open(CORPUS_JSON_PATH, "r", encoding="utf-8") as f:
                corpus = json.load(f)
            self._send_json(200, {
                "metadata": corpus.get("metadata", {}),
                "total_samples": corpus.get("total_samples", 0),
                "v3_challenge_samples": STATE.v3_dataset_samples,
                "v3_checkpoint": STATE.v3_checkpoint_info,
            })
            return

        if path == "/api/models":
            user = self._require_access("soc:read")
            if user is None:
                return
            self._send_json(200, {
                "active_runtime_checkpoint": {
                    "path": "gnn_engine/weights/ebpf_gnn_best.pt",
                    "version": "v1-edge-conditioned",
                    "loaded": os.path.exists(CHECKPOINT_PATH),
                    "threshold": STATE.engine.threshold,
                    "device": STATE.engine.device,
                    "metrics": STATE.checkpoint_metrics,
                },
                "v3_research_checkpoint": STATE.v3_checkpoint_info,
            })
            return

        if path == "/api/simulate":
            user = self._require_access("soc:simulate")
            if user is None:
                return
            self._send_json(405, {"error": "Method Not Allowed: use POST /api/simulate with CSRF token"})
            return

        if path == "/api/users":
            user = self._require_access("users:manage")
            if user is None:
                return
            self._send_json(200, {
                "users": STATE.auth.list_users(user),
                "active_sessions": STATE.auth.list_active_sessions(user),
                "roles": [{"id": r, "label": ROLE_LABELS[r]} for r in VALID_ROLES],
            })
            return

        if path == "/api/audit-logs":
            user = self._require_access("audit:read")
            if user is None:
                return
            raw_limit = query.get("limit", ["120"])[0]
            try:
                limit = int(raw_limit)
            except (TypeError, ValueError):
                self._send_json(400, {"error": "limit must be an integer between 1 and 500"})
                return
            if limit < 1 or limit > 500:
                self._send_json(400, {"error": "limit must be an integer between 1 and 500"})
                return
            with STATE.lock:
                k8s_audit = list(reversed(STATE.mitigator.audit_history[-80:]))
            self._send_json(200, {
                "security_audit_logs": STATE.auth.list_audit_logs(user, limit=limit),
                "login_history": STATE.auth.list_login_history(user, limit=limit),
                "k8s_mitigation_audit": k8s_audit,
            })
            return

        self._send_json(404, {"error": "Endpoint not found"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        client_ip = self._client_ip()

        # Public pre-auth routes (do not require existing session cookie or CSRF)
        if path in {"/api/auth/setup", "/api/auth/login", "/api/auth/reset-request", "/api/auth/reset-confirm"}:
            try:
                body = self._read_json_body()
            except PayloadTooLargeError as exc:
                self._send_json(413, {"error": str(exc)})
                return
            except Exception as exc:
                self._send_json(400, {"error": f"Invalid JSON body: {exc}"})
                return

            try:
                if path == "/api/auth/setup":
                    user = STATE.auth.bootstrap_initial_admin(
                        username=body.get("username", ""),
                        email=body.get("email", ""),
                        full_name=body.get("full_name", "Platform Super Administrator"),
                        password=body.get("password", ""),
                        ip_address=client_ip,
                    )
                    auth_user, raw_sid, csrf_tok, ttl = STATE.auth.authenticate(
                        user["username"], body.get("password", ""), ip_address=client_ip,
                        user_agent=self.headers.get("User-Agent", ""),
                    )
                    cookie = self._build_session_cookie(raw_sid, ttl)
                    self._send_json(201, {
                        "authenticated": True,
                        "user": auth_user,
                        "csrf_token": csrf_tok,
                    }, extra_cookies=[cookie])
                    return

                if path == "/api/auth/login":
                    auth_user, raw_sid, csrf_tok, ttl = STATE.auth.authenticate(
                        identifier=body.get("identifier") or body.get("username") or body.get("email") or "",
                        password=body.get("password", ""),
                        ip_address=client_ip,
                        user_agent=self.headers.get("User-Agent", ""),
                    )
                    cookie = self._build_session_cookie(raw_sid, ttl)
                    self._send_json(200, {
                        "authenticated": True,
                        "user": auth_user,
                        "csrf_token": csrf_tok,
                        "session_expires_in_seconds": ttl,
                    }, extra_cookies=[cookie])
                    return

                if path == "/api/auth/reset-request":
                    STATE.auth.create_password_reset_token(
                        target_username_or_email=body.get("identifier") or body.get("username") or body.get("email") or "",
                        actor=None,
                        ip_address=client_ip,
                    )
                    self._send_json(200, {
                        "status": "accepted",
                        "message": "If an active account matches, an administrator-assisted one-time reset request has been logged.",
                    })
                    return

                if path == "/api/auth/reset-confirm":
                    uname = STATE.auth.confirm_password_reset(
                        raw_token=body.get("token", ""),
                        new_password=body.get("new_password", ""),
                        ip_address=client_ip,
                    )
                    self._send_json(200, {"status": "password_reset_complete", "username": uname})
                    return
            except AuthError as exc:
                self._send_json(exc.status_code, {"error": exc.message})
                return

        # Rate-limit all mutating non-public POST routes before authentication to throttle Bearer guesses
        if not STATE.check_rate_limit(client_ip):
            self._drain_request_body()
            self._send_json(429, {"error": "Rate limit exceeded; slow down mutating requests"})
            return

        # All other POST endpoints require authenticated session + CSRF verification (unless service Bearer token)
        try:
            user, is_bearer = self._authenticate_request(verify_csrf=False)
            if not is_bearer:
                # Re-validate with CSRF check explicitly for cookie sessions
                user, _ = self._authenticate_request(verify_csrf=True)
        except AuthError as exc:
            self._drain_request_body()
            self._send_json(exc.status_code, {"error": exc.message})
            return

        try:
            body = self._read_json_body()
        except PayloadTooLargeError as exc:
            self._send_json(413, {"error": str(exc)})
            return
        except Exception as exc:
            self._send_json(400, {"error": f"Invalid JSON body: {exc}"})
            return

        try:
            if path == "/api/auth/logout":
                raw_sid = self._get_session_cookie()
                STATE.auth.logout(raw_sid, ip_address=client_ip)
                expired_cookie = self._build_session_cookie("", 0)
                self._send_json(200, {"status": "logged_out"}, extra_cookies=[expired_cookie])
                return

            if path == "/api/auth/change-password":
                STATE.auth.change_own_password(
                    user=user,
                    current_password=body.get("current_password", ""),
                    new_password=body.get("new_password", ""),
                    keep_session_id=user.get("session_id"),
                    ip_address=client_ip,
                )
                self._send_json(200, {"status": "password_updated"})
                return

            if path == "/api/incidents/update":
                STATE.auth.require_permission(user, "soc:triage")
                alert_id = int(body.get("alert_id", 0))
                new_status = str(body.get("investigation_status", "")).upper()
                notes = str(body.get("analyst_notes", ""))[:500]
                if new_status not in INCIDENT_STATUSES:
                    self._send_json(400, {"error": f"investigation_status must be one of {INCIDENT_STATUSES}"})
                    return
                updated_item = None
                with STATE.lock:
                    for item in STATE.alerts:
                        if int(item.get("id", -1)) == alert_id:
                            item["investigation_status"] = new_status
                            item["analyst_notes"] = notes
                            item["updated_by"] = user["username"]
                            item["updated_utc"] = datetime.now(timezone.utc).isoformat()
                            updated_item = dict(item)
                            break
                if updated_item is None:
                    self._send_json(404, {"error": f"Incident id {alert_id} not found"})
                    return
                STATE.auth.log_security_event(
                    actor_username=user["username"],
                    actor_user_id=user["id"],
                    actor_role=user["role"],
                    action="INCIDENT_UPDATED",
                    status="SUCCESS",
                    target=f"incident:{alert_id}",
                    ip_address=client_ip,
                    details=f"status={new_status}",
                )
                self._send_json(200, updated_item)
                return

            if path == "/api/users":
                created = STATE.auth.create_user(
                    actor=user,
                    username=body.get("username", ""),
                    email=body.get("email", ""),
                    full_name=body.get("full_name", ""),
                    role=body.get("role", "viewer"),
                    password=body.get("password", ""),
                    ip_address=client_ip,
                )
                self._send_json(201, {"user": created})
                return

            if path == "/api/users/update":
                uid = int(body.get("user_id", 0))
                updated = STATE.auth.update_user(
                    actor=user,
                    target_user_id=uid,
                    role=body.get("role"),
                    full_name=body.get("full_name"),
                    email=body.get("email"),
                    is_active=body.get("is_active"),
                    ip_address=client_ip,
                )
                self._send_json(200, {"user": updated})
                return

            if path == "/api/users/revoke-sessions":
                uid = int(body.get("user_id", 0))
                revoked_count = STATE.auth.revoke_user_sessions(actor=user, target_user_id=uid, ip_address=client_ip)
                self._send_json(200, {"user_id": uid, "revoked_sessions": revoked_count})
                return

            if path == "/api/users/reset-token":
                STATE.auth.require_permission(user, "users:manage")
                ident = str(body.get("username") or body.get("email") or "").strip()
                raw_tok = STATE.auth.create_password_reset_token(ident, actor=user, ip_address=client_ip)
                if not raw_tok:
                    self._send_json(404, {"error": "Active target user not found"})
                    return
                self._send_json(200, {"status": "reset_token_issued", "one_time_token": raw_tok, "expires_seconds": 900})
                return

            if path == "/api/mitigate":
                STATE.auth.require_permission(user, "soc:mitigate")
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
                        result = STATE.mitigator.rollback_mitigation(
                            pod_name=pod_name,
                            namespace=namespace,
                            actor_role=user["role"],
                            actor_permissions=user.get("permissions", []),
                            require_authorization=True,
                        )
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
                            actor_role=user["role"],
                            actor_permissions=user.get("permissions", []),
                            require_authorization=True,
                        )
                        if result.get("status") == "MITIGATED":
                            STATE.mitigations_executed += 1
                    STATE.last_mitigation_status = result.get("status", STATE.last_mitigation_status)
                    STATE.last_updated_utc = datetime.now(timezone.utc).isoformat()
                STATE.auth.log_security_event(
                    actor_username=user["username"],
                    actor_user_id=user["id"],
                    actor_role=user["role"],
                    action=f"K8S_{action.upper()}",
                    status=result.get("status", "UNKNOWN"),
                    target=f"{namespace}/{pod_name}",
                    ip_address=client_ip,
                    details=f"policy={result.get('policy', action)},mode={result.get('execution_mode')}",
                )
                self._send_json(200, result)
                return

            if path == "/api/simulate":
                STATE.auth.require_permission(user, "soc:simulate")
                query = urllib.parse.parse_qs(parsed.query)
                scenario = str(body.get("scenario") or query.get("scenario", ["nginx"])[0])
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
                payload = STATE.evaluate_events(
                    events,
                    pod_name=pod_name,
                    scenario=scenario,
                    persistent_dag=False,
                    actor_username=user["username"],
                    actor_role=user["role"],
                    actor_permissions=user.get("permissions", []),
                )
                STATE.auth.log_security_event(
                    actor_username=user["username"],
                    actor_user_id=user["id"],
                    actor_role=user["role"],
                    action="SCENARIO_SIMULATED",
                    status="SUCCESS",
                    target=scenario,
                    ip_address=client_ip,
                    details=f"score={payload['breakout_score']:.4f},class={payload['threat_classification']}",
                )
                self._send_json(200, payload)
                return

            if path == "/api/events":
                STATE.auth.require_permission(user, "soc:ingest")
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
                    ebpf_ok = check_ebpf_environment(
                        bpf_obj_path=os.path.join(ROOT_DIR, "ebpf", "probes.bpf.o"),
                        shim_path=os.path.join(ROOT_DIR, "ebpf", "libebpf_collector.so"),
                    )["supported"]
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
                                    or ebpf_ok
                                    else "api_ingest"
                                ),
                            )
                        )
                except (KeyError, ValueError, TypeError) as exc:
                    self._send_json(400, {"error": f"Invalid event payload: {exc}"})
                    return

                payload = STATE.evaluate_events(
                    sys_events,
                    pod_name=pod_name,
                    namespace=namespace,
                    scenario="api_ingest",
                    persistent_dag=True,
                    actor_username=user["username"],
                    actor_role=user["role"],
                    actor_permissions=user.get("permissions", []),
                )
                STATE.auth.log_security_event(
                    actor_username=user["username"],
                    actor_user_id=user["id"],
                    actor_role=user["role"],
                    action="EVENTS_INGESTED",
                    status="SUCCESS",
                    target=f"{namespace}/{pod_name}",
                    ip_address=client_ip,
                    details=f"added={payload['events_added']},score={payload['breakout_score']:.4f}",
                )
                self._send_json(200, payload)
                return

            self._send_json(404, {"error": "Endpoint not found"})
        except AuthError as exc:
            self._send_json(exc.status_code, {"error": exc.message})
        except (ValueError, TypeError) as exc:
            self._send_json(400, {"error": f"Invalid request parameter: {exc}"})

    def log_message(self, format, *args):
        pass


class ConcurrentSocHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer configured with larger accept backlog for concurrent SOC load."""

    request_queue_size = 128
    daemon_threads = True
    allow_reuse_address = True


def create_server(
    host: str = HOST,
    port: int = PORT,
    auth_db_path: Optional[str] = None,
    session_ttl_seconds: Optional[int] = None,
) -> ThreadingHTTPServer:
    if auth_db_path is not None or session_ttl_seconds is not None:
        STATE.configure_auth(auth_db_path=auth_db_path, session_ttl_seconds=session_ttl_seconds)
    return ConcurrentSocHTTPServer((host, port), DashboardHandler)


def run_dashboard_server(
    host: str = HOST,
    port: int = PORT,
    auth_db_path: Optional[str] = None,
    session_ttl_seconds: Optional[int] = None,
):
    server = create_server(
        host=host,
        port=port,
        auth_db_path=auth_db_path,
        session_ttl_seconds=session_ttl_seconds,
    )
    print(f"[+] eBPF-GNN Enterprise SOC Dashboard running at http://{host}:{port}/")
    if STATE.auth.needs_initial_setup():
        print("[!] First-run notice: No administrator account initialized yet. Complete web setup at the URL above or run 'python main.py init-admin'.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Stopping dashboard server...")
        server.server_close()


if __name__ == "__main__":
    run_dashboard_server()
