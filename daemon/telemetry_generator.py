"""
eBPF-GNN: High-Fidelity Telemetry & Exploit Scenario Generator
Generates diverse, reproducible synthetic Kubernetes benign workloads and
container breakout exploit telemetry streams.

NOTE: All events emitted by this module explicitly carry
telemetry_source="synthetic_simulator" to distinguish them from live
Linux kernel captures ("ebpf_kernel").
"""

import random
import time
from typing import List, Optional
from daemon.events import SysEvent, EventType


class TelemetryGenerator:
    """Generates synthetic eBPF-compatible telemetry streams for training, testing, and demo."""

    def __init__(self, host_ns_id: int = 4026531840, seed: Optional[int] = None):
        self.host_ns_id = host_ns_id
        self.seed = seed
        self.rng = random.Random(seed)
        self.container_ns_counter = 4026532000
        self.pid_counter = 1000
        self._deterministic_clock = 1_700_000_000_000_000_000 if seed is not None else None

    def _next_pid(self) -> int:
        self.pid_counter += 1
        return self.pid_counter

    def _next_container_ns(self) -> int:
        self.container_ns_counter += 1
        return self.container_ns_counter

    def _base_ts(self) -> int:
        if self._deterministic_clock is not None:
            self._deterministic_clock += 100_000_000
            return self._deterministic_clock
        return time.time_ns()

    # -------------------------------------------------------------
    # BENIGN WORKLOADS (Class 0)
    # -------------------------------------------------------------

    def generate_nginx_workload(self, num_requests: Optional[int] = None) -> List[SysEvent]:
        """Simulates Nginx master/worker processes serving web traffic (includes realistic root master)."""
        if num_requests is None:
            num_requests = self.rng.randint(4, 15)
        events = []
        ns_id = self._next_container_ns()
        master_pid = self._next_pid()
        worker_pid = self._next_pid()
        base_ts = self._base_ts()
        worker_uid = self.rng.choice([33, 101, 0])  # www-data, nginx, or root-in-container

        events.append(SysEvent(
            timestamp_ns=base_ts,
            pid=master_pid,
            tgid=master_pid,
            ppid=1,
            uid=0,
            gid=0,
            cap_effective=0x0000000000000400,  # CAP_NET_BIND_SERVICE
            mnt_ns_id=ns_id,
            pid_ns_id=ns_id,
            net_ns_id=ns_id,
            event_type=EventType.CLONE,
            sub_type=0,
            target_pid=worker_pid,
            bytes_transferred=0,
            comm="nginx",
            target_path="/usr/sbin/nginx",
            pod_name="web-frontend-pod",
            telemetry_source="synthetic_simulator",
        ))

        static_paths = [
            "/usr/share/nginx/html/index.html",
            "/usr/share/nginx/html/app.js",
            "/var/cache/nginx/proxy_temp/cache.bin",
        ]
        for i in range(num_requests):
            ts = base_ts + (i + 1) * self.rng.randint(5_000_000, 25_000_000)
            if i % 4 == 0:
                events.append(SysEvent(
                    timestamp_ns=ts,
                    pid=worker_pid,
                    tgid=worker_pid,
                    ppid=master_pid,
                    uid=worker_uid,
                    gid=worker_uid,
                    cap_effective=0,
                    mnt_ns_id=ns_id,
                    pid_ns_id=ns_id,
                    net_ns_id=ns_id,
                    event_type=EventType.SOCK_CREATE,
                    sub_type=2,  # AF_INET
                    target_pid=0,
                    bytes_transferred=self.rng.randint(128, 2048),
                    comm="nginx",
                    target_path="0.0.0.0:80",
                    pod_name="web-frontend-pod",
                    telemetry_source="synthetic_simulator",
                ))
            events.append(SysEvent(
                timestamp_ns=ts + 500_000,
                pid=worker_pid,
                tgid=worker_pid,
                ppid=master_pid,
                uid=worker_uid,
                gid=worker_uid,
                cap_effective=0,
                mnt_ns_id=ns_id,
                pid_ns_id=ns_id,
                net_ns_id=ns_id,
                event_type=EventType.EXECVE,
                sub_type=0,
                target_pid=0,
                bytes_transferred=0,
                comm="nginx",
                target_path=self.rng.choice(static_paths),
                pod_name="web-frontend-pod",
                telemetry_source="synthetic_simulator",
            ))
            events.append(SysEvent(
                timestamp_ns=ts + 1_000_000,
                pid=worker_pid,
                tgid=worker_pid,
                ppid=master_pid,
                uid=worker_uid,
                gid=worker_uid,
                cap_effective=0,
                mnt_ns_id=ns_id,
                pid_ns_id=ns_id,
                net_ns_id=ns_id,
                event_type=EventType.VFS_WRITE,
                sub_type=0,
                target_pid=0,
                bytes_transferred=self.rng.randint(120, 1024),
                comm="nginx",
                target_path="/var/log/nginx/access.log",
                pod_name="web-frontend-pod",
                telemetry_source="synthetic_simulator",
            ))
        return events

    def generate_redis_workload(self, num_ops: Optional[int] = None) -> List[SysEvent]:
        """Simulates Redis in-memory cache operations and periodic RDB/AOF snapshotting."""
        if num_ops is None:
            num_ops = self.rng.randint(5, 16)
        events = []
        ns_id = self._next_container_ns()
        redis_pid = self._next_pid()
        bg_save_pid = self._next_pid()
        base_ts = self._base_ts()
        uid = self.rng.choice([999, 100, 0])

        for i in range(num_ops):
            ts = base_ts + (i + 1) * self.rng.randint(5_000_000, 20_000_000)
            events.append(SysEvent(
                timestamp_ns=ts,
                pid=redis_pid,
                tgid=redis_pid,
                ppid=1,
                uid=uid,
                gid=uid,
                cap_effective=0,
                mnt_ns_id=ns_id,
                pid_ns_id=ns_id,
                net_ns_id=ns_id,
                event_type=EventType.SOCK_CREATE,
                sub_type=2,
                target_pid=0,
                bytes_transferred=self.rng.randint(64, 4096),
                comm="redis-server",
                target_path="127.0.0.1:6379",
                pod_name="redis-cache-pod",
                telemetry_source="synthetic_simulator",
            ))
            if i % 4 == 0:
                dump_file = self.rng.choice(["/data/dump.rdb", "/data/appendonly.aof"])
                events.append(SysEvent(
                    timestamp_ns=ts + 2_000_000,
                    pid=bg_save_pid,
                    tgid=bg_save_pid,
                    ppid=redis_pid,
                    uid=uid,
                    gid=uid,
                    cap_effective=0,
                    mnt_ns_id=ns_id,
                    pid_ns_id=ns_id,
                    net_ns_id=ns_id,
                    event_type=EventType.VFS_WRITE,
                    sub_type=0,
                    target_pid=0,
                    bytes_transferred=self.rng.randint(2048, 16384),
                    comm="redis-rdb-bgsave",
                    target_path=dump_file,
                    pod_name="redis-cache-pod",
                    telemetry_source="synthetic_simulator",
                ))
        return events

    def generate_cron_build_workload(self) -> List[SysEvent]:
        """Simulates legitimate shell/build/healthcheck scripts inside containers (hard negative)."""
        events = []
        ns_id = self._next_container_ns()
        sh_pid = self._next_pid()
        tool_pid = self._next_pid()
        base_ts = self._base_ts()
        uid = self.rng.choice([1000, 1001, 0])  # Includes legitimate root build containers
        tool_bin, tool_comm = self.rng.choice([
            ("/usr/bin/python3", "python3"),
            ("/usr/bin/gcc", "gcc"),
            ("/usr/bin/make", "make"),
            ("/usr/bin/curl", "curl"),
        ])

        events.append(SysEvent(
            timestamp_ns=base_ts,
            pid=sh_pid,
            tgid=sh_pid,
            ppid=1,
            uid=uid,
            gid=uid,
            cap_effective=0,
            mnt_ns_id=ns_id,
            pid_ns_id=ns_id,
            net_ns_id=ns_id,
            event_type=EventType.EXECVE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=0,
            comm="sh",
            target_path="/bin/sh",
            pod_name="ci-runner-pod",
            telemetry_source="synthetic_simulator",
        ))
        events.append(SysEvent(
            timestamp_ns=base_ts + 4_000_000,
            pid=tool_pid,
            tgid=tool_pid,
            ppid=sh_pid,
            uid=uid,
            gid=uid,
            cap_effective=0,
            mnt_ns_id=ns_id,
            pid_ns_id=ns_id,
            net_ns_id=ns_id,
            event_type=EventType.EXECVE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=0,
            comm=tool_comm,
            target_path=tool_bin,
            pod_name="ci-runner-pod",
            telemetry_source="synthetic_simulator",
        ))
        if self.rng.random() < 0.5:
            events.append(SysEvent(
                timestamp_ns=base_ts + 7_000_000,
                pid=tool_pid,
                tgid=tool_pid,
                ppid=sh_pid,
                uid=uid,
                gid=uid,
                cap_effective=0,
                mnt_ns_id=ns_id,
                pid_ns_id=ns_id,
                net_ns_id=ns_id,
                event_type=EventType.SOCK_CREATE,
                sub_type=2,
                target_pid=0,
                bytes_transferred=512,
                comm=tool_comm,
                target_path="10.0.0.5:443",
                pod_name="ci-runner-pod",
                telemetry_source="synthetic_simulator",
            ))
        events.append(SysEvent(
            timestamp_ns=base_ts + 10_000_000,
            pid=tool_pid,
            tgid=tool_pid,
            ppid=sh_pid,
            uid=uid,
            gid=uid,
            cap_effective=0,
            mnt_ns_id=ns_id,
            pid_ns_id=ns_id,
            net_ns_id=ns_id,
            event_type=EventType.VFS_WRITE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=self.rng.randint(1024, 16384),
            comm=tool_comm,
            target_path=self.rng.choice(["/tmp/build.log", "/app/dist/output.tar.gz", "/var/tmp/check.ok"]),
            pod_name="ci-runner-pod",
            telemetry_source="synthetic_simulator",
        ))
        return events

    # -------------------------------------------------------------
    # ZERO-DAY & CONTAINER ESCAPE EXPLOIT VECTORS (Class 1)
    # Binary names and paths are varied to prevent shortcut memorization.
    # -------------------------------------------------------------

    def generate_dirty_pipe_exploit(self) -> List[SysEvent]:
        """
        CVE-2022-0847 (Dirty Pipe):
        Unprivileged container process overwrites host-cached read-only file -> spawns host root shell.
        """
        events = []
        ns_id = self._next_container_ns()
        attacker_pid = self._next_pid()
        su_pid = self._next_pid()
        base_ts = self._base_ts()
        bin_name = self.rng.choice(["worker", "helper", "probe", "x_bin", "updater"])
        bin_path = self.rng.choice([f"/tmp/.{bin_name}", f"/dev/shm/{bin_name}", f"./{bin_name}"])
        target_file = self.rng.choice(["/etc/passwd", "/etc/shadow", "/etc/sudoers"])

        events.append(SysEvent(
            timestamp_ns=base_ts,
            pid=attacker_pid,
            tgid=attacker_pid,
            ppid=1,
            uid=self.rng.choice([1000, 1001, 33]),
            gid=1001,
            cap_effective=0,
            mnt_ns_id=ns_id,
            pid_ns_id=ns_id,
            net_ns_id=ns_id,
            event_type=EventType.EXECVE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=0,
            comm=bin_name,
            target_path=bin_path,
            pod_name="vulnerable-web-pod",
            telemetry_source="synthetic_simulator",
        ))
        events.append(SysEvent(
            timestamp_ns=base_ts + 2_000_000,
            pid=attacker_pid,
            tgid=attacker_pid,
            ppid=1,
            uid=1001,
            gid=1001,
            cap_effective=0,
            mnt_ns_id=ns_id,
            pid_ns_id=ns_id,
            net_ns_id=ns_id,
            event_type=EventType.VFS_WRITE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=self.rng.randint(32, 256),
            comm=bin_name,
            target_path=target_file,
            pod_name="vulnerable-web-pod",
            telemetry_source="synthetic_simulator",
        ))
        events.append(SysEvent(
            timestamp_ns=base_ts + 4_000_000,
            pid=su_pid,
            tgid=su_pid,
            ppid=attacker_pid,
            uid=0,
            gid=0,
            cap_effective=0xFFFFFFFFFFFFFFFF,
            mnt_ns_id=self.host_ns_id,
            pid_ns_id=self.host_ns_id,
            net_ns_id=self.host_ns_id,
            event_type=EventType.EXECVE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=0,
            comm="su",
            target_path=self.rng.choice(["/bin/sh", "/bin/bash"]),
            pod_name="vulnerable-web-pod",
            telemetry_source="synthetic_simulator",
        ))
        return events

    def generate_runc_breakout_exploit(self) -> List[SysEvent]:
        """
        CVE-2024-21626 (runc cwd leak):
        Leaked host /proc/self/fd descriptor -> setns to host -> host shell spawn.
        """
        events = []
        ns_id = self._next_container_ns()
        attacker_pid = self._next_pid()
        host_shell_pid = self._next_pid()
        base_ts = self._base_ts()
        comm_name = self.rng.choice(["sh", "bash", "init_task", "app_runner"])
        fd_num = self.rng.randint(7, 12)

        events.append(SysEvent(
            timestamp_ns=base_ts,
            pid=attacker_pid,
            tgid=attacker_pid,
            ppid=1,
            uid=0,
            gid=0,
            cap_effective=0x0000000000000020,
            mnt_ns_id=ns_id,
            pid_ns_id=ns_id,
            net_ns_id=ns_id,
            event_type=EventType.EXECVE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=0,
            comm=comm_name,
            target_path=f"/proc/self/fd/{fd_num}",
            pod_name="attacker-job-pod",
            telemetry_source="synthetic_simulator",
        ))
        events.append(SysEvent(
            timestamp_ns=base_ts + 1_500_000,
            pid=attacker_pid,
            tgid=attacker_pid,
            ppid=1,
            uid=0,
            gid=0,
            cap_effective=0xFFFFFFFFFFFFFFFF,
            mnt_ns_id=self.host_ns_id,
            pid_ns_id=self.host_ns_id,
            net_ns_id=self.host_ns_id,
            event_type=EventType.SETNS,
            sub_type=self.host_ns_id,
            target_pid=0,
            bytes_transferred=0,
            comm=comm_name,
            target_path="/proc/1/ns/mnt",
            pod_name="attacker-job-pod",
            telemetry_source="synthetic_simulator",
        ))
        events.append(SysEvent(
            timestamp_ns=base_ts + 3_000_000,
            pid=host_shell_pid,
            tgid=host_shell_pid,
            ppid=attacker_pid,
            uid=0,
            gid=0,
            cap_effective=0xFFFFFFFFFFFFFFFF,
            mnt_ns_id=self.host_ns_id,
            pid_ns_id=self.host_ns_id,
            net_ns_id=self.host_ns_id,
            event_type=EventType.EXECVE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=0,
            comm="sh",
            target_path=self.rng.choice(["/bin/sh", "/bin/bash"]),
            pod_name="attacker-job-pod",
            telemetry_source="synthetic_simulator",
        ))
        return events

    def generate_cap_sys_admin_release_agent_exploit(self) -> List[SysEvent]:
        """
        CAP_SYS_ADMIN cgroup release_agent abuse:
        Mounts cgroup -> writes payload -> sets release_agent -> triggers host root execution.
        """
        events = []
        ns_id = self._next_container_ns()
        attacker_pid = self._next_pid()
        base_ts = self._base_ts()
        comm_name = self.rng.choice(["sh", "python3", "admin_agent", "task"])
        mnt_dir = self.rng.choice(["/tmp/cgrp", "/dev/shm/cg", "/mnt/cgrp"])

        events.append(SysEvent(
            timestamp_ns=base_ts,
            pid=attacker_pid,
            tgid=attacker_pid,
            ppid=1,
            uid=0,
            gid=0,
            cap_effective=0x0000000000200000,  # CAP_SYS_ADMIN
            mnt_ns_id=ns_id,
            pid_ns_id=ns_id,
            net_ns_id=ns_id,
            event_type=EventType.MOUNT,
            sub_type=0,
            target_pid=0,
            bytes_transferred=0,
            comm=comm_name,
            target_path=mnt_dir,
            pod_name="privileged-agent-pod",
            telemetry_source="synthetic_simulator",
        ))
        events.append(SysEvent(
            timestamp_ns=base_ts + 1_000_000,
            pid=attacker_pid,
            tgid=attacker_pid,
            ppid=1,
            uid=0,
            gid=0,
            cap_effective=0x0000000000200000,
            mnt_ns_id=ns_id,
            pid_ns_id=ns_id,
            net_ns_id=ns_id,
            event_type=EventType.VFS_WRITE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=self.rng.randint(64, 256),
            comm=comm_name,
            target_path="/tmp/cmd",
            pod_name="privileged-agent-pod",
            telemetry_source="synthetic_simulator",
        ))
        events.append(SysEvent(
            timestamp_ns=base_ts + 2_000_000,
            pid=attacker_pid,
            tgid=attacker_pid,
            ppid=1,
            uid=0,
            gid=0,
            cap_effective=0x0000000000200000,
            mnt_ns_id=ns_id,
            pid_ns_id=ns_id,
            net_ns_id=ns_id,
            event_type=EventType.VFS_WRITE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=32,
            comm=comm_name,
            target_path="/sys/fs/cgroup/release_agent",
            pod_name="privileged-agent-pod",
            telemetry_source="synthetic_simulator",
        ))
        events.append(SysEvent(
            timestamp_ns=base_ts + 3_000_000,
            pid=attacker_pid,
            tgid=attacker_pid,
            ppid=1,
            uid=0,
            gid=0,
            cap_effective=0x0000000000200000,
            mnt_ns_id=ns_id,
            pid_ns_id=ns_id,
            net_ns_id=ns_id,
            event_type=EventType.VFS_WRITE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=4,
            comm=comm_name,
            target_path="/sys/fs/cgroup/cgroup.procs",
            pod_name="privileged-agent-pod",
            telemetry_source="synthetic_simulator",
        ))
        # Step 5: Host kernel invokes release_agent payload in host namespace as UID 0
        host_exec_pid = self._next_pid()
        events.append(SysEvent(
            timestamp_ns=base_ts + 4_000_000,
            pid=host_exec_pid,
            tgid=host_exec_pid,
            ppid=attacker_pid,
            uid=0,
            gid=0,
            cap_effective=0xFFFFFFFFFFFFFFFF,
            mnt_ns_id=self.host_ns_id,
            pid_ns_id=self.host_ns_id,
            net_ns_id=self.host_ns_id,
            event_type=EventType.EXECVE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=0,
            comm="sh",
            target_path="/tmp/cmd",
            pod_name="privileged-agent-pod",
            telemetry_source="synthetic_simulator",
        ))
        return events

    def generate_docker_sock_exploit(self) -> List[SysEvent]:
        """
        Docker/Containerd Socket Abuse (T1610):
        Writes to mounted container runtime socket to spawn privileged host-mounted pod.
        """
        events = []
        ns_id = self._next_container_ns()
        attacker_pid = self._next_pid()
        host_pid = self._next_pid()
        base_ts = self._base_ts()
        sock_path = self.rng.choice(["/var/run/docker.sock", "/run/containerd/containerd.sock"])
        client_comm = self.rng.choice(["curl", "python3", "socat", "sh"])

        events.append(SysEvent(
            timestamp_ns=base_ts,
            pid=attacker_pid,
            tgid=attacker_pid,
            ppid=1,
            uid=0,
            gid=0,
            cap_effective=0,
            mnt_ns_id=ns_id,
            pid_ns_id=ns_id,
            net_ns_id=ns_id,
            event_type=EventType.VFS_WRITE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=self.rng.randint(512, 2048),
            comm=client_comm,
            target_path=sock_path,
            pod_name="monitoring-pod",
            telemetry_source="synthetic_simulator",
        ))
        events.append(SysEvent(
            timestamp_ns=base_ts + 4_000_000,
            pid=host_pid,
            tgid=host_pid,
            ppid=attacker_pid,
            uid=0,
            gid=0,
            cap_effective=0xFFFFFFFFFFFFFFFF,
            mnt_ns_id=self.host_ns_id,
            pid_ns_id=self.host_ns_id,
            net_ns_id=self.host_ns_id,
            event_type=EventType.EXECVE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=0,
            comm="sh",
            target_path="/bin/sh",
            pod_name="monitoring-pod",
            telemetry_source="synthetic_simulator",
        ))
        return events

    def generate_ptrace_injection_exploit(self) -> List[SysEvent]:
        """
        Cross-Boundary Process Injection (T1055):
        Container process with CAP_SYS_PTRACE injects shellcode into a host process via ptrace.
        """
        events = []
        ns_id = self._next_container_ns()
        attacker_pid = self._next_pid()
        host_target_pid = self.rng.choice([512, 640, 780, 910])
        base_ts = self._base_ts()
        comm_name = self.rng.choice(["gdb", "python3", "mem_tool", "agent_dbg"])

        events.append(SysEvent(
            timestamp_ns=base_ts,
            pid=attacker_pid,
            tgid=attacker_pid,
            ppid=1,
            uid=0,
            gid=0,
            cap_effective=0x0000000000080000,  # CAP_SYS_PTRACE
            mnt_ns_id=ns_id,
            pid_ns_id=ns_id,
            net_ns_id=ns_id,
            event_type=EventType.PTRACE,
            sub_type=4,  # PTRACE_POKETEXT
            target_pid=host_target_pid,
            bytes_transferred=self.rng.randint(32, 512),
            comm=comm_name,
            target_path="",
            pod_name="debug-pod",
            telemetry_source="synthetic_simulator",
        ))
        return events
