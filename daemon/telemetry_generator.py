"""
eBPF-GNN: High-Fidelity Telemetry & Exploit Scenario Generator
Generates realistic Kubernetes benign workloads and zero-day container breakout exploits.
"""

import time
import random
from typing import List, Tuple
from daemon.events import SysEvent, EventType


class TelemetryGenerator:
    """Generates synthetic eBPF telemetry streams for training and evaluation."""

    def __init__(self, host_ns_id: int = 4026531840):
        self.host_ns_id = host_ns_id
        self.container_ns_counter = 4026532000
        self.pid_counter = 1000

    def _next_pid(self) -> int:
        self.pid_counter += 1
        return self.pid_counter

    def _next_container_ns(self) -> int:
        self.container_ns_counter += 1
        return self.container_ns_counter

    # -------------------------------------------------------------
    # BENIGN WORKLOADS (Class 0)
    # -------------------------------------------------------------

    def generate_nginx_workload(self, num_requests: int = 15) -> List[SysEvent]:
        """Simulates Nginx worker process handling web traffic."""
        events = []
        ns_id = self._next_container_ns()
        master_pid = self._next_pid()
        worker_pid = self._next_pid()
        base_ts = time.time_ns()

        # Nginx master forks worker
        events.append(SysEvent(
            timestamp_ns=base_ts,
            pid=master_pid,
            tgid=master_pid,
            ppid=1,
            uid=0,
            gid=0,
            cap_effective=0x0000000000000000,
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
        ))

        # Handle requests
        for i in range(num_requests):
            ts = base_ts + (i + 1) * 20_000_000
            # Read static file
            events.append(SysEvent(
                timestamp_ns=ts,
                pid=worker_pid,
                tgid=worker_pid,
                ppid=master_pid,
                uid=33,  # www-data
                gid=33,
                cap_effective=0,
                mnt_ns_id=ns_id,
                pid_ns_id=ns_id,
                net_ns_id=ns_id,
                event_type=EventType.EXECVE,
                sub_type=0,
                target_pid=0,
                bytes_transferred=0,
                comm="nginx",
                target_path="/usr/share/nginx/html/index.html",
                pod_name="web-frontend-pod",
            ))
            # Write access log
            events.append(SysEvent(
                timestamp_ns=ts + 1_000_000,
                pid=worker_pid,
                tgid=worker_pid,
                ppid=master_pid,
                uid=33,
                gid=33,
                cap_effective=0,
                mnt_ns_id=ns_id,
                pid_ns_id=ns_id,
                net_ns_id=ns_id,
                event_type=EventType.VFS_WRITE,
                sub_type=0,
                target_pid=0,
                bytes_transferred=random.randint(120, 512),
                comm="nginx",
                target_path="/var/log/nginx/access.log",
                pod_name="web-frontend-pod",
            ))
        return events

    def generate_redis_workload(self, num_ops: int = 15) -> List[SysEvent]:
        """Simulates Redis in-memory cache operations and periodic snapshotting."""
        events = []
        ns_id = self._next_container_ns()
        redis_pid = self._next_pid()
        base_ts = time.time_ns()

        for i in range(num_ops):
            ts = base_ts + (i + 1) * 15_000_000
            # Socket I/O
            events.append(SysEvent(
                timestamp_ns=ts,
                pid=redis_pid,
                tgid=redis_pid,
                ppid=1,
                uid=999,  # redis user
                gid=999,
                cap_effective=0,
                mnt_ns_id=ns_id,
                pid_ns_id=ns_id,
                net_ns_id=ns_id,
                event_type=EventType.SOCK_CREATE,
                sub_type=2,  # AF_INET
                target_pid=0,
                bytes_transferred=random.randint(64, 1024),
                comm="redis-server",
                target_path="127.0.0.1:6379",
                pod_name="redis-cache-pod",
            ))
            if i % 5 == 0:
                # Periodic RDB dump write
                events.append(SysEvent(
                    timestamp_ns=ts + 2_000_000,
                    pid=redis_pid,
                    tgid=redis_pid,
                    ppid=1,
                    uid=999,
                    gid=999,
                    cap_effective=0,
                    mnt_ns_id=ns_id,
                    pid_ns_id=ns_id,
                    net_ns_id=ns_id,
                    event_type=EventType.VFS_WRITE,
                    sub_type=0,
                    target_pid=0,
                    bytes_transferred=random.randint(2048, 8192),
                    comm="redis-server",
                    target_path="/data/dump.rdb",
                    pod_name="redis-cache-pod",
                ))
        return events

    def generate_cron_build_workload(self) -> List[SysEvent]:
        """Simulates regular build scripts / python jobs."""
        events = []
        ns_id = self._next_container_ns()
        sh_pid = self._next_pid()
        py_pid = self._next_pid()
        base_ts = time.time_ns()

        events.append(SysEvent(
            timestamp_ns=base_ts,
            pid=sh_pid,
            tgid=sh_pid,
            ppid=1,
            uid=1000,
            gid=1000,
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
        ))
        events.append(SysEvent(
            timestamp_ns=base_ts + 5_000_000,
            pid=py_pid,
            tgid=py_pid,
            ppid=sh_pid,
            uid=1000,
            gid=1000,
            cap_effective=0,
            mnt_ns_id=ns_id,
            pid_ns_id=ns_id,
            net_ns_id=ns_id,
            event_type=EventType.EXECVE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=0,
            comm="python3",
            target_path="/usr/bin/python3",
            pod_name="ci-runner-pod",
        ))
        events.append(SysEvent(
            timestamp_ns=base_ts + 10_000_000,
            pid=py_pid,
            tgid=py_pid,
            ppid=sh_pid,
            uid=1000,
            gid=1000,
            cap_effective=0,
            mnt_ns_id=ns_id,
            pid_ns_id=ns_id,
            net_ns_id=ns_id,
            event_type=EventType.VFS_WRITE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=4096,
            comm="python3",
            target_path="/tmp/build.log",
            pod_name="ci-runner-pod",
        ))
        return events

    # -------------------------------------------------------------
    # ZERO-DAY & CONTAINER ESCAPE EXPLOIT VECTORS (Class 1)
    # -------------------------------------------------------------

    def generate_dirty_pipe_exploit(self) -> List[SysEvent]:
        """
        CVE-2022-0847 (Dirty Pipe):
        Container unprivileged process writes to host cached page/pipe -> corrupts /etc/passwd -> root execve.
        """
        events = []
        ns_id = self._next_container_ns()
        attacker_pid = self._next_pid()
        su_pid = self._next_pid()
        base_ts = time.time_ns()

        # Step 1: Exploit binary runs inside container
        events.append(SysEvent(
            timestamp_ns=base_ts,
            pid=attacker_pid,
            tgid=attacker_pid,
            ppid=1,
            uid=1001,
            gid=1001,
            cap_effective=0,
            mnt_ns_id=ns_id,
            pid_ns_id=ns_id,
            net_ns_id=ns_id,
            event_type=EventType.EXECVE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=0,
            comm="exploit",
            target_path="./dirtypipe",
            pod_name="vulnerable-web-pod",
        ))

        # Step 2: Causal write into read-only mapped host /etc/passwd via pipe splice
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
            bytes_transferred=64,
            comm="exploit",
            target_path="/etc/passwd",
            pod_name="vulnerable-web-pod",
        ))

        # Step 3: Spawn root shell on host
        events.append(SysEvent(
            timestamp_ns=base_ts + 4_000_000,
            pid=su_pid,
            tgid=su_pid,
            ppid=attacker_pid,
            uid=0,  # Escalated to ROOT
            gid=0,
            cap_effective=0xFFFFFFFFFFFFFFFF,
            mnt_ns_id=self.host_ns_id,  # Breaking out into Host Mount Namespace
            pid_ns_id=self.host_ns_id,
            net_ns_id=self.host_ns_id,
            event_type=EventType.EXECVE,
            sub_type=0,
            target_pid=0,
            bytes_transferred=0,
            comm="su",
            target_path="/bin/sh",
            pod_name="vulnerable-web-pod",
        ))
        return events

    def generate_runc_breakout_exploit(self) -> List[SysEvent]:
        """
        CVE-2024-21626 (runc cwd leak):
        Leaked host /proc/self/fd descriptor -> setns to host -> execution of breakout binary.
        """
        events = []
        ns_id = self._next_container_ns()
        attacker_pid = self._next_pid()
        host_shell_pid = self._next_pid()
        base_ts = time.time_ns()

        # Step 1: Access leaked host file descriptor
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
            comm="runc_leak",
            target_path="/proc/self/fd/9",
            pod_name="attacker-job-pod",
        ))

        # Step 2: Switch namespace to host (setns)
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
            comm="runc_leak",
            target_path="/proc/1/ns/mnt",
            pod_name="attacker-job-pod",
        ))

        # Step 3: Spawn host root shell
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
            target_path="/bin/sh",
            pod_name="attacker-job-pod",
        ))
        return events

    def generate_cap_sys_admin_release_agent_exploit(self) -> List[SysEvent]:
        """
        CAP_SYS_ADMIN abuse:
        Mounts cgroup -> writes script payload -> writes to release_agent -> triggers host root command execution.
        """
        events = []
        ns_id = self._next_container_ns()
        attacker_pid = self._next_pid()
        base_ts = time.time_ns()

        # Step 1: Mount cgroup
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
            comm="cgroup_esc",
            target_path="/tmp/cgrp",
            pod_name="privileged-agent-pod",
        ))

        # Step 2: Write exploit payload script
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
            bytes_transferred=128,
            comm="cgroup_esc",
            target_path="/cmd",
            pod_name="privileged-agent-pod",
        ))

        # Step 3: Write payload path into release_agent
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
            comm="cgroup_esc",
            target_path="/sys/fs/cgroup/release_agent",
            pod_name="privileged-agent-pod",
        ))

        # Step 4: Trigger release execution on host kernel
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
            comm="cgroup_esc",
            target_path="/sys/fs/cgroup/cgroup.procs",
            pod_name="privileged-agent-pod",
        ))
        return events

    def generate_docker_sock_exploit(self) -> List[SysEvent]:
        """
        Docker Daemon Socket Abuse:
        Accesses /var/run/docker.sock to create a privileged container mounted to host root.
        """
        events = []
        ns_id = self._next_container_ns()
        attacker_pid = self._next_pid()
        base_ts = time.time_ns()

        # Step 1: Write to /var/run/docker.sock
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
            bytes_transferred=1024,
            comm="curl",
            target_path="/var/run/docker.sock",
            pod_name="monitoring-pod",
        ))

        # Step 2: Spawn host shell through container daemon
        host_pid = self._next_pid()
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
        ))
        return events

    def generate_ptrace_injection_exploit(self) -> List[SysEvent]:
        """
        Process Injection (T1055):
        Container process injects code into a host process via ptrace.
        """
        events = []
        ns_id = self._next_container_ns()
        attacker_pid = self._next_pid()
        host_target_pid = 512  # e.g., host sshd
        base_ts = time.time_ns()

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
            bytes_transferred=64,
            comm="injector",
            target_path="",
            pod_name="debug-pod",
        ))
        return events
