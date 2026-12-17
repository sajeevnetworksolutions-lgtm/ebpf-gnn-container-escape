"""
eBPF-GNN: System Event Definitions & Ctypes Struct Mapping
Maps in-kernel eBPF ring buffer telemetry to Python objects with verified 224-byte ABI parity.
"""

import ctypes
from dataclasses import dataclass
from enum import IntEnum
from typing import Optional


class EventType(IntEnum):
    UNKNOWN = 0
    EXECVE = 1       # sys_enter_execve
    SETNS = 2        # sys_enter_setns
    VFS_WRITE = 3    # kprobe/vfs_write
    PTRACE = 4       # sys_enter_ptrace
    CLONE = 5        # sched_process_fork / clone
    SOCK_CREATE = 6  # sys_enter_socket
    MOUNT = 7        # sys_enter_mount


class NamespaceType(IntEnum):
    UNKNOWN = 0
    PID = 1
    MNT = 2
    NET = 3
    IPC = 4
    UTS = 5
    USER = 6


def _decode_c_str(raw_bytes: bytes) -> str:
    """Decodes a NUL-terminated C fixed char buffer safely (truncates at first NUL)."""
    return raw_bytes.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


class RawSysEvent(ctypes.Structure):
    """
    Exact memory representation of struct sys_event_t in ebpf/probes.h.
    Ordered by descending alignment (u64 -> u32 -> u16 -> char[]) with 0 implicit padding.
    """
    _fields_ = [
        ("timestamp_ns", ctypes.c_uint64),
        ("cap_effective", ctypes.c_uint64),
        ("bytes_transferred", ctypes.c_uint64),
        ("cgroup_id", ctypes.c_uint64),
        ("pid", ctypes.c_uint32),
        ("tgid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("mnt_ns_id", ctypes.c_uint32),
        ("pid_ns_id", ctypes.c_uint32),
        ("net_ns_id", ctypes.c_uint32),
        ("target_pid", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("event_type", ctypes.c_uint16),
        ("sub_type", ctypes.c_uint16),
        ("seq_no", ctypes.c_uint32),
        ("comm", ctypes.c_char * 16),
        ("target_path", ctypes.c_char * 128),
    ]


assert ctypes.sizeof(RawSysEvent) == 224, (
    f"ABI mismatch: RawSysEvent is {ctypes.sizeof(RawSysEvent)} bytes, expected 224"
)


@dataclass
class SysEvent:
    timestamp_ns: int
    pid: int
    tgid: int
    ppid: int
    uid: int
    gid: int
    cap_effective: int
    mnt_ns_id: int
    pid_ns_id: int
    net_ns_id: int
    event_type: EventType
    sub_type: int
    target_pid: int
    bytes_transferred: int
    comm: str
    target_path: str
    cgroup_id: int = 0
    flags: int = 0
    seq_no: int = 0
    container_id: Optional[str] = None
    pod_name: Optional[str] = None
    is_host_ns: bool = False
    telemetry_source: str = "synthetic_simulator"

    @classmethod
    def from_raw(
        cls,
        raw: RawSysEvent,
        host_mnt_ns: int = 4026531840,
        telemetry_source: str = "ebpf_kernel",
    ) -> "SysEvent":
        comm_str = _decode_c_str(bytes(raw.comm))
        target_str = _decode_c_str(bytes(raw.target_path))
        etype = (
            EventType(raw.event_type)
            if raw.event_type in EventType._value2member_map_
            else EventType.UNKNOWN
        )
        return cls(
            timestamp_ns=raw.timestamp_ns,
            pid=raw.pid,
            tgid=raw.tgid,
            ppid=raw.ppid,
            uid=raw.uid,
            gid=raw.gid,
            cap_effective=raw.cap_effective,
            mnt_ns_id=raw.mnt_ns_id,
            pid_ns_id=raw.pid_ns_id,
            net_ns_id=raw.net_ns_id,
            event_type=etype,
            sub_type=raw.sub_type,
            target_pid=raw.target_pid,
            bytes_transferred=raw.bytes_transferred,
            comm=comm_str,
            target_path=target_str,
            cgroup_id=raw.cgroup_id,
            flags=raw.flags,
            seq_no=raw.seq_no,
            is_host_ns=(raw.mnt_ns_id == host_mnt_ns and host_mnt_ns != 0),
            telemetry_source=telemetry_source,
        )

    @classmethod
    def from_bytes(
        cls,
        buf: bytes,
        host_mnt_ns: int = 4026531840,
        telemetry_source: str = "ebpf_kernel",
    ) -> "SysEvent":
        expected = ctypes.sizeof(RawSysEvent)
        if len(buf) < expected:
            raise ValueError(f"Buffer too small ({len(buf)} bytes < {expected} bytes)")
        raw = RawSysEvent.from_buffer_copy(buf[:expected])
        return cls.from_raw(raw, host_mnt_ns=host_mnt_ns, telemetry_source=telemetry_source)
