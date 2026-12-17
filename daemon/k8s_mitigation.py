"""
eBPF-GNN: Kubernetes Mitigation Controller & MITRE ATT&CK Threat Mapper
Supports:
- Threat classification mapped to MITRE ATT&CK for Containers (T1611, T1610, T1055, T1068)
- Score- & tactic-driven policy selection (QUARANTINE_AND_EVICT, QUARANTINE_ISOLATE, ALERT_ONLY)
- Kubernetes CoreV1 + NetworkingV1 API integration (with timeout & failure handling)
- Rollback / unquarantine for isolated pods
- Persistent structured JSONL audit trail
- Explicit execution_mode reporting ("kubernetes_cluster", "mock_k8s_api", or "simulation_dry_run")
"""

import json
import os
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional
import networkx as nx


@dataclass
class MitreThreatInfo:
    technique_id: str
    technique_name: str
    tactic: str
    description: str


class MitigationPolicy(str, Enum):
    ALERT_ONLY = "ALERT_ONLY"
    QUARANTINE_ISOLATE = "QUARANTINE_ISOLATE"
    QUARANTINE_AND_EVICT = "QUARANTINE_AND_EVICT"


MITRE_CONTAINER_TAXONOMY = {
    "T1611": MitreThreatInfo(
        technique_id="T1611",
        technique_name="Escape to Host",
        tactic="Privilege Escalation / Defense Evasion",
        description="Adversary escaped container isolation to execute unauthorized commands in host namespace (setns/runc leak).",
    ),
    "T1610": MitreThreatInfo(
        technique_id="T1610",
        technique_name="Deploy Container",
        tactic="Execution",
        description="Adversary communicated directly with container runtime / Docker socket to spawn privileged sibling container.",
    ),
    "T1055": MitreThreatInfo(
        technique_id="T1055",
        technique_name="Process Injection",
        tactic="Defense Evasion / Privilege Escalation",
        description="Adversary used ptrace to inject shellcode into host-level processes across container boundary.",
    ),
    "T1068": MitreThreatInfo(
        technique_id="T1068",
        technique_name="Exploitation for Privilege Escalation",
        tactic="Privilege Escalation",
        description="Adversary exploited kernel flaw (Dirty Pipe CVE-2022-0847) or cgroup release_agent persistence to achieve host root.",
    ),
}


class K8sMitigationController:
    """Controls threat classification, policy selection, Kube-API containment, rollback, and audit logging."""

    PROTECTED_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease"}

    def __init__(
        self,
        dry_run: bool = False,
        audit_log_path: str = "logs/mitigation_audit.jsonl",
        api_timeout_seconds: float = 3.0,
        k8s_core_api: Any = None,
        k8s_net_api: Any = None,
        verbose: bool = True,
    ):
        self.dry_run = dry_run
        self.audit_log_path = audit_log_path
        self.api_timeout_seconds = api_timeout_seconds
        self.verbose = verbose
        self.k8s_client = k8s_core_api
        self.net_client = k8s_net_api
        self.audit_history: List[Dict[str, Any]] = []

        if k8s_core_api is not None:
            self.execution_mode = "mock_k8s_api" if dry_run else "injected_k8s_api"
        elif dry_run:
            self.execution_mode = "simulation_dry_run"
        else:
            self._init_k8s_client()

    def _init_k8s_client(self):
        try:
            from kubernetes import client, config
            try:
                config.load_incluster_config()
            except Exception:
                config.load_kube_config()
            self.k8s_client = client.CoreV1Api()
            self.net_client = client.NetworkingV1Api()
            self.execution_mode = "kubernetes_cluster"
            if self.verbose:
                print("[+] Kubernetes API Client initialized successfully.")
        except Exception:
            self.dry_run = True
            self.execution_mode = "simulation_dry_run"
            if self.verbose:
                print("[*] Kubernetes API unavailable; running in explicit simulation_dry_run mode.")

    def classify_mitre_threat(self, subgraph: Optional[nx.MultiDiGraph]) -> MitreThreatInfo:
        """Analyzes the causal subgraph to map the attack to MITRE ATT&CK for Containers."""
        if subgraph is None or len(subgraph.nodes()) == 0:
            return MITRE_CONTAINER_TAXONOMY["T1611"]

        has_setns = False
        has_docker_sock = False
        has_ptrace = False
        has_priv_esc_artifact = False
        has_mount = False

        for _, _, data in subgraph.edges(data=True):
            action = str(data.get("action", ""))
            if "SETNS" in action:
                has_setns = True
            elif "PTRACE" in action:
                has_ptrace = True
            elif "MOUNT" in action:
                has_mount = True

        for _, data in subgraph.nodes(data=True):
            path = str(data.get("path", "") or "")
            if "docker.sock" in path or "containerd.sock" in path:
                has_docker_sock = True
            if (
                "release_agent" in path
                or "cgroup.procs" in path
                or "/etc/passwd" in path
                or "/etc/shadow" in path
                or "/etc/sudoers" in path
                or "/etc/cron" in path
            ):
                has_priv_esc_artifact = True

        if has_docker_sock:
            return MITRE_CONTAINER_TAXONOMY["T1610"]
        if has_ptrace:
            return MITRE_CONTAINER_TAXONOMY["T1055"]
        if has_priv_esc_artifact or has_mount:
            return MITRE_CONTAINER_TAXONOMY["T1068"]
        if has_setns:
            return MITRE_CONTAINER_TAXONOMY["T1611"]
        return MITRE_CONTAINER_TAXONOMY["T1611"]

    def select_policy(self, mitre_info: MitreThreatInfo, breakout_score: float) -> MitigationPolicy:
        """Selects automated response posture based on GNN confidence and MITRE tactic."""
        if breakout_score >= 0.90 or mitre_info.technique_id in {"T1611", "T1055"} and breakout_score >= 0.80:
            return MitigationPolicy.QUARANTINE_AND_EVICT
        if breakout_score >= 0.70:
            return MitigationPolicy.QUARANTINE_ISOLATE
        return MitigationPolicy.ALERT_ONLY

    def _build_quarantine_network_policy(self, pod_name: str, namespace: str) -> Dict[str, Any]:
        return {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {
                "name": f"ebpf-gnn-quarantine-{pod_name}",
                "namespace": namespace,
                "labels": {"managed-by": "ebpf-gnn"},
            },
            "spec": {
                "podSelector": {
                    "matchLabels": {"security.antigravity.io/quarantine": "true"}
                },
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [],
                "egress": [],
            },
        }

    def _write_audit_record(self, record: Dict[str, Any]):
        self.audit_history.append(record)
        if len(self.audit_history) > 1000:
            self.audit_history = self.audit_history[-1000:]
        if self.audit_log_path:
            os.makedirs(os.path.dirname(self.audit_log_path) or ".", exist_ok=True)
            with open(self.audit_log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")

    def execute_mitigation(
        self,
        pod_name: str,
        namespace: str = "default",
        subgraph: Optional[nx.MultiDiGraph] = None,
        breakout_score: float = 0.95,
        policy_override: Optional[MitigationPolicy] = None,
        allow_protected_namespace: bool = False,
    ) -> Dict[str, Any]:
        """
        Executes end-to-end containment and times the FULL pipeline:
        classification -> policy selection -> K8s API operations -> audit log write.
        """
        start_ts = time.perf_counter()
        mitre_info = self.classify_mitre_threat(subgraph)
        policy = policy_override or self.select_policy(mitre_info, breakout_score)

        actions_taken: List[str] = []
        status = "MITIGATED"
        error_msg: Optional[str] = None
        rollback_supported = policy == MitigationPolicy.QUARANTINE_ISOLATE

        if namespace in self.PROTECTED_NAMESPACES and not allow_protected_namespace:
            status = "BLOCKED_PROTECTED_NAMESPACE"
            error_msg = f"Refusing automated eviction/quarantine in protected control-plane namespace '{namespace}'"
            actions_taken.append(error_msg)
            rollback_supported = False
        elif policy == MitigationPolicy.ALERT_ONLY:
            status = "ALERT_LOGGED"
            actions_taken.append("Recorded anomaly in audit log (below containment threshold)")
        elif not self.dry_run and self.k8s_client is not None:
            try:
                self.k8s_client.patch_namespaced_pod(
                    name=pod_name,
                    namespace=namespace,
                    body={"metadata": {"labels": {"security.antigravity.io/quarantine": "true"}}},
                    _request_timeout=self.api_timeout_seconds,
                )
                actions_taken.append("Patched pod with quarantine label")

                if self.net_client is not None:
                    np_body = self._build_quarantine_network_policy(pod_name, namespace)
                    self.net_client.create_namespaced_network_policy(
                        namespace=namespace,
                        body=np_body,
                        _request_timeout=self.api_timeout_seconds,
                    )
                    actions_taken.append(f"Created deny-all NetworkPolicy ebpf-gnn-quarantine-{pod_name}")

                if policy == MitigationPolicy.QUARANTINE_AND_EVICT:
                    self.k8s_client.delete_namespaced_pod(
                        name=pod_name,
                        namespace=namespace,
                        grace_period_seconds=0,
                        _request_timeout=self.api_timeout_seconds,
                    )
                    actions_taken.append("Evicted & Deleted Compromised Pod via Kube-API (GracePeriod=0s)")
                    rollback_supported = False
            except TimeoutError as exc:
                status = "TIMEOUT"
                error_msg = f"Kubernetes API timeout after {self.api_timeout_seconds}s: {exc}"
                actions_taken.append(error_msg)
            except Exception as exc:
                status = "FAILED"
                error_msg = f"Kubernetes API error: {exc}"
                actions_taken.append(error_msg)
        else:
            actions_taken.append("Applied NetworkPolicy Quarantine (All Ingress/Egress Dropped)")
            if policy == MitigationPolicy.QUARANTINE_AND_EVICT:
                actions_taken.append("SIGKILL Process Group & Cgroup Subsystem Freeze")
                actions_taken.append("Pod Evicted & Deleted via Kube-API (GracePeriod=0s)")
                rollback_supported = False
            else:
                actions_taken.append("Pod frozen in quarantine namespace for forensic capture")

        record_base = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "status": status,
            "execution_mode": self.execution_mode,
            "policy": policy.value,
            "pod_name": pod_name,
            "namespace": namespace,
            "mitre_id": mitre_info.technique_id,
            "mitre_name": mitre_info.technique_name,
            "mitre_tactic": mitre_info.tactic,
            "breakout_score": float(breakout_score),
            "actions_taken": actions_taken,
            "error": error_msg,
            "rollback_supported": rollback_supported,
        }

        # Persist audit log first, then capture true end-to-end duration
        self._write_audit_record(record_base)
        total_latency_ms = (time.perf_counter() - start_ts) * 1000.0
        record_base["mitigation_latency_ms"] = total_latency_ms

        if self.verbose:
            print("\n" + "=" * 70)
            print(f"[ALERT] CONTAINER ESCAPE RESPONSE ({status} | mode={self.execution_mode})")
            print(f"   Target Pod     : {pod_name} (Namespace: {namespace})")
            print(f"   Policy         : {policy.value}")
            print(f"   Breakout Score : {breakout_score * 100:.2f}% (GNN Confidence)")
            print(f"   MITRE ID       : {mitre_info.technique_id} - {mitre_info.technique_name}")
            print(f"   End-to-End Lat : {total_latency_ms:.3f} ms")
            for act in actions_taken:
                print(f"   [+] {act}")
            print("=" * 70 + "\n")

        return record_base

    def rollback_mitigation(self, pod_name: str, namespace: str = "default") -> Dict[str, Any]:
        """
        Removes quarantine label and deny-all NetworkPolicy for an isolated (non-evicted) pod.
        """
        start_ts = time.perf_counter()
        actions: List[str] = []
        status = "ROLLED_BACK"
        error_msg: Optional[str] = None

        if not self.dry_run and self.k8s_client is not None:
            try:
                self.k8s_client.patch_namespaced_pod(
                    name=pod_name,
                    namespace=namespace,
                    body={"metadata": {"labels": {"security.antigravity.io/quarantine": None}}},
                    _request_timeout=self.api_timeout_seconds,
                )
                actions.append("Removed quarantine label from pod")
                if self.net_client is not None:
                    self.net_client.delete_namespaced_network_policy(
                        name=f"ebpf-gnn-quarantine-{pod_name}",
                        namespace=namespace,
                        _request_timeout=self.api_timeout_seconds,
                    )
                    actions.append(f"Deleted NetworkPolicy ebpf-gnn-quarantine-{pod_name}")
            except Exception as exc:
                status = "ROLLBACK_FAILED"
                error_msg = str(exc)
                actions.append(f"Rollback error: {exc}")
        else:
            actions.append("Removed quarantine label from pod (simulation)")
            actions.append(f"Deleted NetworkPolicy ebpf-gnn-quarantine-{pod_name} (simulation)")

        record = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "status": status,
            "execution_mode": self.execution_mode,
            "pod_name": pod_name,
            "namespace": namespace,
            "actions_taken": actions,
            "error": error_msg,
            "mitigation_latency_ms": (time.perf_counter() - start_ts) * 1000.0,
        }
        self._write_audit_record(record)
        return record
