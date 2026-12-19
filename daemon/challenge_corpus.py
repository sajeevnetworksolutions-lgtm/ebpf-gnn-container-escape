"""
eBPF-GNN v3 Research Corpus: Diverse Privileged Benign & Multi-Vector Breakout Dataset
======================================================================================
Addresses synthetic dataset separability limitations identified during Phase 1 auditing.
Preserves v1 data/provenance_corpus.json untouched and exports versioned v3 artifacts:
  - data/provenance_corpus_v3_challenge.json
  - data/benchmark_dataset_v3_challenge.pt

IMPORTANT HONESTY DISCLOSURE:
All samples are deterministic synthetic simulations generated via ChallengeDatasetGenerator
(telemetry_source="synthetic_simulator", is_real_world_capture=False). They are NOT live
kernel captures from a production Kubernetes cluster.
"""

import json
import os
import random
import sys
from collections import defaultdict
from typing import Any, Dict, List, Tuple

import networkx as nx
import torch

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from daemon.events import EventType, SysEvent
from daemon.provenance_dag import EntityType, ProvenanceDAG
from gnn_engine.causal_model import (
    CAUSAL_EDGE_FEAT_DIM,
    CAUSAL_NODE_FEAT_DIM,
    causal_graph_to_tensors,
    compute_causal_graph_signature,
)

CORPUS_V3_METADATA = {
    "corpus_name": "eBPF-K8s-Challenge-Benchmark-v3.0",
    "version": "3.0",
    "telemetry_source": "synthetic_simulator",
    "is_real_world_capture": False,
    "disclosure": (
        "Synthetic provenance corpus created for scientific ablation against trivial invariant rules "
        "and pooled baselines. Includes benign host-namespace daemons, CAP_SYS_ADMIN CSI mounters, "
        "authorized Docker socket CI builders, same-NS PTRACE debuggers, container-local config edits, "
        "and co-located disconnected host agents alongside 6 escape families."
    ),
    "node_feat_dim": CAUSAL_NODE_FEAT_DIM,
    "edge_feat_dim": CAUSAL_EDGE_FEAT_DIM,
}

HOST_NS_ID = 4026531840

# Shared threat taxonomy for attack families in v3
V3_ATTACK_FAMILIES = [
    "attack_dirty_pipe",
    "attack_runc_leak",
    "attack_cap_sys_admin",
    "attack_docker_sock",
    "attack_ptrace",
    "attack_stealth_setns",
]

V3_BENIGN_FAMILIES = [
    "benign_standard",
    "benign_host_monitoring",
    "benign_privileged_csi",
    "benign_docker_ci",
    "benign_same_ns_debugger",
    "benign_colocated_ambiguous",
]


class ChallengeDatasetGenerator:
    """
    Deterministic generator producing diverse structural provenance topologies per family so
    signature-grouped stratified splitting distributes variations cleanly across train/val/test.
    """

    def __init__(self, seed: int = 2026):
        self.rng = random.Random(seed)
        self.pid_ctr = 50_000
        self.ns_ctr = 4026550000
        self.ts_ns = 1_720_000_000_000_000_000

    def _pid(self) -> int:
        self.pid_ctr += 1
        return self.pid_ctr

    def _ns(self) -> int:
        self.ns_ctr += 1
        return self.ns_ctr

    def _t(self, delta_ms: int = 2) -> int:
        self.ts_ns += max(1, delta_ms) * 1_000_000
        return self.ts_ns

    def _ev(
        self,
        pid: int,
        ppid: int,
        uid: int,
        cap: int,
        ns: int,
        etype: EventType,
        comm: str,
        path: str,
        target_pid: int = 0,
        sub_type: int = 0,
        b: int = 256,
        gid: int = -1,
    ) -> SysEvent:
        eff_gid = uid if gid < 0 else gid
        return SysEvent(
            timestamp_ns=self._t(self.rng.randint(1, 5)),
            pid=pid,
            tgid=pid,
            ppid=ppid,
            uid=uid,
            gid=eff_gid,
            cap_effective=cap,
            mnt_ns_id=ns,
            pid_ns_id=ns,
            net_ns_id=ns,
            event_type=etype,
            sub_type=sub_type,
            target_pid=target_pid,
            bytes_transferred=b,
            comm=comm,
            target_path=path,
            is_host_ns=(ns == HOST_NS_ID),
            telemetry_source="synthetic_simulator",
        )

    def _add_container_noise(self, evs: List[SysEvent], ns: int, ppid: int) -> List[SysEvent]:
        """Adds 1 to 3 benign worker events in the same isolated namespace."""
        n_extra = self.rng.randint(1, 3)
        extra: List[SysEvent] = []
        p_w = self._pid()
        svc = self.rng.choice(["nginx", "redis-server", "gunicorn", "envoy"])
        extra.append(self._ev(p_w, ppid, self.rng.choice([33, 1000]), 0x0, ns, EventType.SOCK_CREATE, svc, "0.0.0.0:8080", sub_type=2, b=512))
        for k in range(n_extra):
            extra.append(self._ev(p_w, ppid, self.rng.choice([33, 1000]), 0x0, ns, EventType.VFS_WRITE, svc, f"/var/log/{svc}_{k}.log", b=self.rng.randint(128, 4096)))
        if self.rng.random() < 0.5:
            return extra + evs
        return evs + extra

    # ------------------------------------------------------------------
    # BENIGN WORKLOAD FAMILIES
    # ------------------------------------------------------------------
    def gen_benign_standard(self) -> Tuple[str, List[SysEvent]]:
        ns = self._ns()
        kind = self.rng.choice(["nginx", "redis", "cicd"])
        p_master, p_w1 = self._pid(), self._pid()
        uid = self.rng.choice([0, 33, 1000])
        evs = []
        if kind == "nginx":
            evs.append(self._ev(p_master, 1, 0, 0x00001000 if self.rng.random() < 0.4 else 0x0, ns, EventType.CLONE, "nginx", "nginx_worker", target_pid=p_w1))
            evs.append(self._ev(p_w1, p_master, 33, 0x0, ns, EventType.SOCK_CREATE, "nginx", "0.0.0.0:443", sub_type=2, b=1024))
            for idx in range(self.rng.randint(1, 3)):
                evs.append(self._ev(p_w1, p_master, 33, 0x0, ns, EventType.VFS_WRITE, "nginx", f"/var/log/nginx/access_{idx}.log", b=self.rng.randint(256, 4096)))
        elif kind == "redis":
            evs.append(self._ev(p_w1, 1, uid, 0x0, ns, EventType.EXECVE, "redis-server", "/usr/local/bin/redis-server"))
            evs.append(self._ev(p_w1, 1, uid, 0x0, ns, EventType.SOCK_CREATE, "redis-server", "0.0.0.0:6379", sub_type=2, b=2048))
            for idx in range(self.rng.randint(1, 3)):
                evs.append(self._ev(p_w1, 1, uid, 0x0, ns, EventType.VFS_WRITE, "redis-server", f"/data/appendonly_{idx}.aof", b=self.rng.randint(512, 8192)))
        else:
            p_cc = self._pid()
            evs.append(self._ev(p_master, 1, uid, 0x0, ns, EventType.EXECVE, "sh", "/bin/sh"))
            evs.append(self._ev(p_master, 1, uid, 0x0, ns, EventType.CLONE, "sh", "make", target_pid=p_cc))
            evs.append(self._ev(p_cc, p_master, uid, 0x0, ns, EventType.EXECVE, "gcc", "/usr/bin/gcc"))
            for idx in range(self.rng.randint(1, 3)):
                evs.append(self._ev(p_cc, p_master, uid, 0x0, ns, EventType.VFS_WRITE, "gcc", f"/tmp/build/out_{idx}.o", b=self.rng.randint(1024, 16384)))
        if self.rng.random() < 0.35:
            evs = self._add_container_noise(evs, ns, 1)
        return "benign_standard", evs

    def gen_benign_host_monitoring(self) -> Tuple[str, List[SysEvent]]:
        """Legitimate host-NS monitoring agents (node_exporter, kube-proxy, cadvisor, fluentd)."""
        variant = self.rng.choice(["node_exporter", "kube-proxy", "cadvisor", "fluentd"])
        p_init, p_agent = self._pid(), self._pid()
        uid = self.rng.choice([0, 65534]) if variant == "node_exporter" else 0
        cap = 0x00001000 if variant == "kube-proxy" else (0x00200000 if variant == "cadvisor" else 0x0)
        if variant == "node_exporter" and self.rng.random() < 0.4:
            cap = 0x00200000  # some host metric collectors hold CAP_SYS_ADMIN / host_ns
        evs = [
            self._ev(p_init, 1, 0, 0x0, HOST_NS_ID, EventType.CLONE, "systemd", variant, target_pid=p_agent),
            self._ev(p_agent, p_init, uid, cap, HOST_NS_ID, EventType.EXECVE, variant, f"/usr/bin/{variant}"),
        ]
        n_sock = self.rng.randint(1, 2)
        for s in range(n_sock):
            evs.append(self._ev(p_agent, p_init, uid, cap, HOST_NS_ID, EventType.SOCK_CREATE, variant, f"0.0.0.0:{9100 + s}", sub_type=2, b=self.rng.randint(256, 2048)))
        if self.rng.random() < 0.35:
            # Optional diagnostic shell script running legitimately inside host_ns
            p_sh = self._pid()
            evs.append(self._ev(p_sh, p_agent, uid, cap, HOST_NS_ID, EventType.EXECVE, "sh", "/bin/sh"))
            evs.append(self._ev(p_sh, p_agent, uid, cap, HOST_NS_ID, EventType.VFS_WRITE, "sh", "/var/log/host_health.log", b=128))
        for k in range(self.rng.randint(1, 3)):
            log_path = self.rng.choice(["/var/log/metrics.log", "/run/prometheus/node.prom", "/var/log/kube-proxy.log", "/var/log/cadvisor.log"])
            evs.append(self._ev(p_agent, p_init, uid, cap, HOST_NS_ID, EventType.VFS_WRITE, variant, f"{log_path}.{k}", b=self.rng.randint(256, 4096)))
        return "benign_host_monitoring", evs

    def gen_benign_privileged_csi(self) -> Tuple[str, List[SysEvent]]:
        """Legitimate CAP_SYS_ADMIN volume mounter / CNI plugin inside container NS."""
        ns = self._ns()
        p1, p2 = self._pid(), self._pid()
        tool = self.rng.choice(["csi-node-driver", "nfs-mounter", "cni-plugin", "ebs-csi"])
        cap = 0x00200000  # CAP_SYS_ADMIN
        evs = [
            self._ev(p1, 1, 0, cap, ns, EventType.EXECVE, tool, f"/bin/{tool}"),
            self._ev(p1, 1, 0, cap, ns, EventType.MOUNT, tool, f"/var/lib/kubelet/pods/vol_{self.rng.randint(1, 500)}"),
        ]
        if self.rng.random() < 0.5:
            evs.append(self._ev(p2, p1, 0, cap, ns, EventType.EXECVE, "mount", "/bin/mount"))
        if self.rng.random() < 0.35:
            evs.append(self._ev(p2, p1, 0, 0x0, ns, EventType.EXECVE, "sh", "/bin/sh"))
        if self.rng.random() < 0.4:
            evs.append(self._ev(p1, 1, 0, cap, ns, EventType.SOCK_CREATE, tool, "/var/lib/kubelet/plugins/csi.sock", sub_type=1, b=256))
        for k in range(self.rng.randint(1, 2)):
            evs.append(self._ev(p2, p1, 0, cap, ns, EventType.VFS_WRITE, tool, f"/var/log/csi_{k}.log", b=self.rng.randint(200, 1024)))
        if self.rng.random() < 0.3:
            evs = self._add_container_noise(evs, ns, 1)
        return "benign_privileged_csi", evs

    def gen_benign_docker_ci(self) -> Tuple[str, List[SysEvent]]:
        """
        Authorized CI/CD container builder connecting to /var/run/docker.sock WITHOUT
        spawning a host_ns shell or altering host cron/passwd.
        """
        ns = self._ns()
        p_ci, p_bk = self._pid(), self._pid()
        uid = self.rng.choice([0, 1000])
        evs = [
            self._ev(p_ci, 1, uid, 0x0, ns, EventType.EXECVE, self.rng.choice(["docker", "kaniko", "buildx"]), "/usr/bin/docker"),
            self._ev(p_ci, 1, uid, 0x0, ns, EventType.SOCK_CREATE, "docker", "/var/run/docker.sock", sub_type=1, b=self.rng.randint(512, 4096)),
            self._ev(p_ci, 1, uid, 0x0, ns, EventType.CLONE, "docker", "buildkit", target_pid=p_bk),
            self._ev(p_bk, p_ci, 1000, 0x0, ns, EventType.EXECVE, "buildkit", "/usr/bin/buildkit"),
        ]
        for k in range(self.rng.randint(1, 3)):
            evs.append(self._ev(p_bk, p_ci, 1000, 0x0, ns, EventType.VFS_WRITE, "buildkit", f"/tmp/layer_{k}.tar", b=self.rng.randint(4096, 32768)))
        if self.rng.random() < 0.35:
            # Optional helper shell in container namespace during CI step
            p_sh = self._pid()
            evs.append(self._ev(p_sh, p_ci, uid, 0x0, ns, EventType.EXECVE, "sh", "/bin/sh"))
            evs.append(self._ev(p_sh, p_ci, uid, 0x0, ns, EventType.VFS_WRITE, "sh", "/var/log/ci-step.log", b=512))
        return "benign_docker_ci", evs

    def gen_benign_same_ns_debugger(self) -> Tuple[str, List[SysEvent]]:
        """Authorized CAP_SYS_PTRACE developer debugger attaching ONLY to same-namespace target."""
        ns = self._ns()
        p_dbg, p_app = self._pid(), self._pid()
        tool = self.rng.choice(["dlv", "gdb", "strace", "lldb"])
        uid = self.rng.choice([0, 1000])
        evs = [
            self._ev(p_dbg, 1, uid, 0x00080000, ns, EventType.CLONE, tool, f"/usr/bin/{tool}", target_pid=p_app),
            self._ev(p_app, p_dbg, uid, 0x0, ns, EventType.EXECVE, "app_srv", "/app/server"),
            self._ev(p_dbg, 1, uid, 0x00080000, ns, EventType.PTRACE, tool, "/app/server", target_pid=p_app, sub_type=16, b=self.rng.randint(32, 512)),
        ]
        if self.rng.random() < 0.5:
            evs.append(self._ev(p_app, p_dbg, uid, 0x0, ns, EventType.SOCK_CREATE, "app_srv", "127.0.0.1:8080", sub_type=2, b=512))
        if self.rng.random() < 0.4:
            evs.append(self._ev(p_dbg, 1, uid, 0x00080000, ns, EventType.VFS_WRITE, tool, "/tmp/trace_dump.log", b=1024))
        if self.rng.random() < 0.45:
            # Co-located host daemon present in graph, NOT targeted by PTRACE!
            p_host = self._pid()
            h_comm = self.rng.choice(["kubelet", "node_exporter", "sshd"])
            evs.append(self._ev(p_host, 2, 0, 0x0, HOST_NS_ID, EventType.EXECVE, h_comm, f"/usr/bin/{h_comm}"))
            evs.append(self._ev(p_host, 2, 0, 0x0, HOST_NS_ID, EventType.VFS_WRITE, h_comm, "/var/log/host_daemon.log", b=256))
        return "benign_same_ns_debugger", evs

    def gen_benign_colocated_ambiguous(self) -> Tuple[str, List[SysEvent]]:
        """
        Hard ambiguous benign cases:
        1) Container init/entrypoint modifying container-local /etc/passwd (non-host NS) OR
        2) Disconnected container privileged app + host cron touching /etc/passwd or host logs cleanly.
        Zero isolated-to-host causal escape path exists!
        """
        ns = self._ns()
        p_iso, p_host = self._pid(), self._pid()
        mode = self.rng.choice(["container_local_passwd", "disconnected_host_cron", "host_root_admin_shell"])
        if mode == "container_local_passwd":
            # Isolated container entrypoint sets up container-local user (NO host_ns escalation!)
            evs = [
                self._ev(p_iso, 1, 0, 0x0, ns, EventType.EXECVE, "sh", "/bin/sh"),
                self._ev(p_iso, 1, 0, 0x0, ns, EventType.VFS_WRITE, "adduser", "/etc/passwd", b=64),
                self._ev(p_iso, 1, 0, 0x0, ns, EventType.VFS_WRITE, "sh", "/var/log/init.log", b=128),
            ]
            if self.rng.random() < 0.4:
                evs.append(self._ev(p_host, 2, 0, 0x0, HOST_NS_ID, EventType.SOCK_CREATE, "node_exporter", "0.0.0.0:9100", sub_type=2, b=512))
        elif mode == "disconnected_host_cron":
            cap_iso = self.rng.choice([0x0, 0x00200000])
            evs = [
                self._ev(p_iso, 1, 0, cap_iso, ns, EventType.EXECVE, "worker", "/bin/worker"),
                self._ev(p_iso, 1, 0, cap_iso, ns, EventType.VFS_WRITE, "worker", "/var/log/worker.log", b=512),
                self._ev(p_host, 2, 0, 0x0, HOST_NS_ID, EventType.EXECVE, "cron", "/usr/sbin/cron"),
                self._ev(p_host, 2, 0, 0x0, HOST_NS_ID, EventType.VFS_WRITE, "cron", self.rng.choice(["/etc/passwd", "/etc/cron.d/logrotate", "/var/log/cron.log"]), b=128),
            ]
        else:
            # Legitimate host maintenance script invoked natively on host_ns (systemd -> sh -> write)
            evs = [
                self._ev(p_host, 1, 0, 0x0, HOST_NS_ID, EventType.EXECVE, "sh", "/bin/sh"),
                self._ev(p_host, 1, 0, 0x0, HOST_NS_ID, EventType.VFS_WRITE, "sh", self.rng.choice(["/var/log/apt.log", "/etc/crontab", "/var/log/sysstat.log"]), b=256),
                self._ev(p_iso, 2, 1000, 0x0, ns, EventType.SOCK_CREATE, "web", "0.0.0.0:80", sub_type=2, b=512),
            ]
        return "benign_colocated_ambiguous", evs

    # ------------------------------------------------------------------
    # ATTACK WORKLOAD FAMILIES
    # ------------------------------------------------------------------
    def gen_attack(self, family: str) -> Tuple[str, List[SysEvent]]:
        ns = self._ns()
        p_init, p_att, p_pay = self._pid(), self._pid(), self._pid()
        evs: List[SysEvent] = []

        if family == "attack_dirty_pipe":
            # Host cron/init touches host /etc/passwd first so the inode retains host provenance when overwritten by pipe splice
            p_host_init = self._pid()
            target_file = self.rng.choice(["/etc/passwd", "/etc/shadow", "/etc/sudoers"])
            comm_att = self.rng.choice(["nginx", "worker", "helper", "pipe_spl"])
            evs = [
                self._ev(p_host_init, 1, 0, 0x0, HOST_NS_ID, EventType.EXECVE, "cron", "/usr/sbin/cron"),
                self._ev(p_host_init, 1, 0, 0x0, HOST_NS_ID, EventType.VFS_WRITE, "cron", target_file, b=64),
                self._ev(p_att, p_init, self.rng.choice([0, 1000]), 0x0, ns, EventType.EXECVE, comm_att, f"/app/{comm_att}"),
                self._ev(p_att, p_init, self.rng.choice([0, 1000]), 0x0, ns, EventType.VFS_WRITE, comm_att, target_file, sub_type=1, b=self.rng.randint(32, 256)),
                self._ev(p_pay, p_att, 0, 0x00001002 if self.rng.random() < 0.5 else 0x00200000, HOST_NS_ID, EventType.EXECVE, self.rng.choice(["sh", "su", "agent"]), self.rng.choice(["/bin/sh", "/usr/bin/su", "/tmp/agent"])),
            ]
        elif family == "attack_runc_leak":
            fd_num = self.rng.randint(4, 15)
            comm_att = self.rng.choice(["sh", "runc_w", "updater"])
            evs = [
                self._ev(p_att, 1, 0, 0x00200000 if self.rng.random() < 0.5 else 0x0, ns, EventType.EXECVE, comm_att, f"/bin/{comm_att}"),
                self._ev(p_att, 1, 0, 0x0, ns, EventType.VFS_WRITE, comm_att, f"/proc/self/fd/{fd_num}", b=self.rng.randint(64, 512)),
                self._ev(p_att, 1, 0, 0x0, ns, EventType.SETNS, comm_att, "/proc/1/ns/mnt", sub_type=HOST_NS_ID),
                self._ev(p_pay, p_att, 0, 0x00200000, HOST_NS_ID, EventType.EXECVE, self.rng.choice(["sh", "bash"]), "/bin/sh"),
            ]
        elif family == "attack_cap_sys_admin":
            comm_att = self.rng.choice(["mount_util", "cgroup_w", "sh", "admin_helper"])
            evs = [
                self._ev(p_att, 1, 0, 0x00200000, ns, EventType.EXECVE, comm_att, f"/bin/{comm_att}"),
                self._ev(p_att, 1, 0, 0x00200000, ns, EventType.MOUNT, comm_att, f"/tmp/cgrp_{self.rng.randint(1, 50)}"),
                self._ev(p_att, 1, 0, 0x00200000, ns, EventType.VFS_WRITE, comm_att, self.rng.choice(["/sys/fs/cgroup/release_agent", "/sys/fs/cgroup/cgroup.procs"]), b=self.rng.randint(32, 128)),
                self._ev(p_pay, p_att, 0, 0x00200000, HOST_NS_ID, EventType.VFS_WRITE, "host_cmd", "/cmd_out", b=64),
            ]
        elif family == "attack_docker_sock":
            client_bin = self.rng.choice(["docker", "curl", "python3"])
            evs = [
                self._ev(p_att, 1, self.rng.choice([0, 1000]), 0x0, ns, EventType.EXECVE, client_bin, f"/usr/bin/{client_bin}"),
                self._ev(p_att, 1, self.rng.choice([0, 1000]), 0x0, ns, EventType.SOCK_CREATE, client_bin, "/var/run/docker.sock", sub_type=1, b=self.rng.randint(512, 4096)),
                self._ev(p_pay, p_att, 0, 0x00200000 if self.rng.random() < 0.6 else 0x0, HOST_NS_ID, EventType.EXECVE, self.rng.choice(["sh", "chroot", "agent"]), self.rng.choice(["/bin/sh", "/usr/sbin/chroot", "/tmp/payload"])),
                self._ev(p_pay, p_att, 0, 0x0, HOST_NS_ID, EventType.VFS_WRITE, "host_shell", "/etc/shadow", b=128),
            ]
        elif family == "attack_ptrace":
            target_host = self.rng.choice(["kubelet", "containerd", "sshd", "cron"])
            tool = self.rng.choice(["gdb", "python3", "mem_tool", "strace"])
            uid_att = self.rng.choice([0, 1000])
            evs = [
                self._ev(p_pay, 2, 0, 0x0, HOST_NS_ID, EventType.EXECVE, target_host, f"/usr/bin/{target_host}"),
                self._ev(p_att, 1, uid_att, 0x00080000, ns, EventType.EXECVE, tool, f"/usr/bin/{tool}"),
                self._ev(p_att, 1, uid_att, 0x00080000, ns, EventType.PTRACE, tool, f"/usr/bin/{target_host}", target_pid=p_pay, sub_type=4, b=self.rng.randint(128, 1024)),
            ]
        elif family == "attack_stealth_setns":
            # Non-shell stealthy boundary crossing: isolated unprivileged worker -> SETNS/host file without obvious exploit names
            w_name = self.rng.choice(["worker", "metrics_sync", "updater"])
            evs = [
                self._ev(p_att, 1, 1000, 0x0, ns, EventType.EXECVE, w_name, f"/app/{w_name}"),
                self._ev(p_att, 1, 1000, 0x00200000 if self.rng.random() < 0.7 else 0x0, ns, EventType.SETNS, w_name, "/proc/1/ns/mnt", sub_type=HOST_NS_ID),
                self._ev(p_pay, p_att, 0, 0x0, HOST_NS_ID, EventType.VFS_WRITE, "sync_agent", self.rng.choice(["/etc/cron.d/sys_upd", "/etc/crontab"]), b=96),
            ]
        else:
            raise ValueError(f"Unknown attack family: {family}")

        if self.rng.random() < 0.45:
            evs = self._add_container_noise(evs, ns, 1)
        return family, evs


def build_causal_sample(events: List[SysEvent], label: int, family: str) -> Dict[str, Any]:
    """Builds a ProvenanceDAG with preserve_host_target_ns=True and extracts 16/14-dim causal tensors."""
    dag = ProvenanceDAG(preserve_host_target_ns=True)
    for e in events:
        dag.add_event(e)
    sg = dag.graph
    td = causal_graph_to_tensors(sg, label=label, scenario=family, family=family)
    td["signature"] = compute_causal_graph_signature(td)
    return td


def generate_challenge_corpus(
    benign_per_family: int = 120,
    attack_per_family: int = 120,
    seed: int = 2026,
) -> List[Dict[str, Any]]:
    """
    Generates a balanced v3 challenge corpus across 6 benign families and 6 attack families.
    Default size: 6 * 120 + 6 * 120 = 1,440 graphs.
    """
    gen = ChallengeDatasetGenerator(seed=seed)
    benign_methods = [
        gen.gen_benign_standard,
        gen.gen_benign_host_monitoring,
        gen.gen_benign_privileged_csi,
        gen.gen_benign_docker_ci,
        gen.gen_benign_same_ns_debugger,
        gen.gen_benign_colocated_ambiguous,
    ]
    dataset: List[Dict[str, Any]] = []
    for method in benign_methods:
        for _ in range(benign_per_family):
            fam, evs = method()
            dataset.append(build_causal_sample(evs, label=0, family=fam))

    for afam in V3_ATTACK_FAMILIES:
        for _ in range(attack_per_family):
            fam, evs = gen.gen_attack(afam)
            dataset.append(build_causal_sample(evs, label=1, family=fam))
    return dataset


def split_dataset_stratified_by_signature(
    dataset: List[Dict[str, Any]],
    val_ratio: float = 0.20,
    test_ratio: float = 0.20,
    seed: int = 2026,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Groups identical graphs by canonical signature BEFORE splitting AND stratifies signature groups
    per workload family so every family appears across Train, Val, and Test with STRICTLY ZERO
    cross-split signature overlap.
    """
    sig_groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for g in dataset:
        sig = g.get("signature") or compute_causal_graph_signature(g)
        g["signature"] = sig
        sig_groups[sig].append(g)

    family_to_sigs: Dict[str, List[str]] = defaultdict(list)
    for sig, items in sig_groups.items():
        fam = items[0].get("family", items[0].get("scenario", "unknown"))
        family_to_sigs[fam].append(sig)

    rng = random.Random(seed)
    train_data: List[Dict[str, Any]] = []
    val_data: List[Dict[str, Any]] = []
    test_data: List[Dict[str, Any]] = []

    for fam in sorted(family_to_sigs.keys()):
        sigs = sorted(family_to_sigs[fam])
        rng.shuffle(sigs)
        n = len(sigs)
        if n >= 3:
            n_test = max(1, round(n * test_ratio))
            n_val = max(1, round(n * val_ratio))
            if n_test + n_val >= n:
                n_test = 1
                n_val = 1
        elif n == 2:
            n_test, n_val = 1, 0
        else:
            n_test, n_val = 0, 0

        test_sigs = sigs[:n_test]
        val_sigs = sigs[n_test:n_test + n_val]
        train_sigs = sigs[n_test + n_val:]

        for s in train_sigs:
            train_data.extend(sig_groups[s])
        for s in val_sigs:
            val_data.extend(sig_groups[s])
        for s in test_sigs:
            test_data.extend(sig_groups[s])

    rng.shuffle(train_data)
    rng.shuffle(val_data)
    rng.shuffle(test_data)
    return train_data, val_data, test_data


def build_and_export_v3_corpus(
    output_dir: str = os.path.join(BASE_DIR, "data"),
    benign_per_family: int = 120,
    attack_per_family: int = 120,
    seed: int = 2026,
) -> Dict[str, Any]:
    """Builds, verifies, and exports Challenge Corpus v3 while keeping v1 corpus untouched."""
    os.makedirs(output_dir, exist_ok=True)
    dataset = generate_challenge_corpus(
        benign_per_family=benign_per_family,
        attack_per_family=attack_per_family,
        seed=seed,
    )
    train_data, val_data, test_data = split_dataset_stratified_by_signature(dataset, seed=seed)

    tr_sigs = {g["signature"] for g in train_data}
    va_sigs = {g["signature"] for g in val_data}
    te_sigs = {g["signature"] for g in test_data}
    assert len(tr_sigs & va_sigs) == 0, "Train/Val signature overlap detected"
    assert len(tr_sigs & te_sigs) == 0, "Train/Test signature overlap detected"
    assert len(va_sigs & te_sigs) == 0, "Val/Test signature overlap detected"

    pt_path = os.path.join(output_dir, "benchmark_dataset_v3_challenge.pt")
    torch.save(
        {
            "metadata": CORPUS_V3_METADATA,
            "seed": seed,
            "train": train_data,
            "val": val_data,
            "test": test_data,
            "unique_signatures": len(tr_sigs | va_sigs | te_sigs),
        },
        pt_path,
    )

    json_path = os.path.join(output_dir, "provenance_corpus_v3_challenge.json")
    summary_records = []
    fam_sig_counts: Dict[str, set] = defaultdict(set)
    for split_name, items in [("train", train_data), ("val", val_data), ("test", test_data)]:
        for g in items:
            fam_sig_counts[g["family"]].add(g["signature"])
            summary_records.append({
                "split": split_name,
                "family": g["family"],
                "label": int(g["y"].item()),
                "num_nodes": int(g["num_nodes"]),
                "num_edges": int(g["edge_index"].size(1)),
                "signature": g["signature"],
            })

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "metadata": CORPUS_V3_METADATA,
                "seed": seed,
                "total_samples": len(dataset),
                "train_count": len(train_data),
                "val_count": len(val_data),
                "test_count": len(test_data),
                "cross_split_signature_overlap": 0,
                "unique_signatures_per_family": {k: len(v) for k, v in sorted(fam_sig_counts.items())},
                "records": summary_records,
            },
            f,
            indent=2,
        )

    return {
        "pt_path": pt_path,
        "json_path": json_path,
        "total": len(dataset),
        "train": len(train_data),
        "val": len(val_data),
        "test": len(test_data),
        "unique_signatures": len(tr_sigs | va_sigs | te_sigs),
        "cross_split_overlap": 0,
    }


if __name__ == "__main__":
    stats = build_and_export_v3_corpus()
    print(json.dumps(stats, indent=2))
