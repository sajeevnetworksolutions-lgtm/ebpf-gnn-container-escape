"""
eBPF-GNN: System Event Definitions & Ctypes Struct Mapping
Maps in-kernel eBPF ring buffer telemetry to Python objects.
"""

import ctypes
from dataclasses import dataclass
from enum import IntEnum
from typing import Optional


class EventType(IntEnum):
    UNKNOWN = 0
    EXECVE = 1       # sys_enter_execve
    SETNS = 2        # sys_enter_setns
    VFS_WRITE = 3    # sys_enter_vfs_write
    PTRACE = 4       # sys_enter_ptrace
    CLONE = 5        # sys_enter_clone / fork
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


class RawSysEvent(ctypes.Structure):
    """Exact memory representation of struct sys_event_t in ebpf/probes.h"""
    _fields_ = [
        ("timestamp_ns", ctypes.c_uint64),
        ("pid", ctypes.c_uint32),
        ("tgid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("cap_effective", ctypes.c_uint64),
        ("mnt_ns_id", ctypes.c_uint32),
        ("pid_ns_id", ctypes.c_uint32),
        ("net_ns_id", ctypes.c_uint32),
        ("event_type", ctypes.c_uint16),
        ("sub_type", ctypes.c_uint16),
        ("target_pid", ctypes.c_uint32),
        ("bytes_transferred", ctypes.c_uint64),
        ("comm", ctypes.c_char * 16),
        ("target_path", ctypes.c_char * 128),
    ]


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
    container_id: Optional[str] = None
    pod_name: Optional[str] = None
    is_host_ns: bool = False

    @classmethod
    def from_raw(cls, raw: RawSysEvent, host_mnt_ns: int = 4026531840):
        comm_str = raw.comm.decode("utf-8", errors="ignore").strip("\x00")
        target_str = raw.target_path.decode("utf-8", errors="ignore").strip("\x00")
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
            event_type=EventType(raw.event_type) if raw.event_type in EventType._value2member_map_ else EventType.UNKNOWN,
            sub_type=raw.sub_type,
            target_pid=raw.target_pid,
            bytes_transferred=raw.bytes_transferred,
            comm=comm_str,
            target_path=target_str,
            is_host_ns=(raw.mnt_ns_id == host_mnt_ns)
        )
