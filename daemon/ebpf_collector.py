"""
eBPF-GNN: Userspace eBPF Ring-Buffer Collector & Lifecycle Manager
Loads libebpf_collector.so + probes.bpf.o on Linux hosts, decodes ring-buffer
records into SysEvent streams, resolves container/cgroup metadata, enforces
timestamp ordering, tracks lost/dropped kernel events, and cleanly releases
kernel BPF links on shutdown.
"""

import ctypes
import heapq
import os
import platform
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from daemon.events import RawSysEvent, SysEvent


class KernelTelemetryUnavailableError(RuntimeError):
    """Raised when live Linux kernel eBPF capture cannot be started in the current environment."""


@dataclass
class CollectorStats:
    events_received: int = 0
    events_dispatched: int = 0
    kernel_events_submitted: int = 0
    kernel_events_dropped: int = 0
    decode_errors: int = 0
    reordered_events: int = 0
    is_running: bool = False
    telemetry_source: str = "ebpf_kernel"
    last_timestamp_ns: int = 0


def check_ebpf_environment(
    bpf_obj_path: str = "ebpf/probes.bpf.o",
    shim_path: str = "ebpf/libebpf_collector.so",
) -> Dict[str, object]:
    """
    Inspects the host OS, kernel privileges, bpffs mount, and compiled artifacts
    to determine whether live kernel eBPF collection is supported.
    """
    sys_name = platform.system()
    reasons: List[str] = []

    if sys_name != "Linux":
        reasons.append(f"Host OS is '{sys_name}'; Linux kernel (>=5.8 with BTF) is required for eBPF ringbuf.")
    else:
        if not os.path.exists("/sys/kernel/btf/vmlinux"):
            reasons.append("Missing /sys/kernel/btf/vmlinux (kernel BTF CO-RE support required).")
        if not os.path.exists("/sys/fs/bpf"):
            reasons.append("Missing /sys/fs/bpf filesystem.")
        euid = os.geteuid() if hasattr(os, "geteuid") else -1
        if euid != 0:
            reasons.append(f"Effective UID is {euid}; CAP_BPF/CAP_SYS_ADMIN (or root) is required to attach probes.")
        if not os.path.exists(bpf_obj_path):
            reasons.append(f"Compiled eBPF object '{bpf_obj_path}' not found (run `make -C ebpf`).")
        if not os.path.exists(shim_path):
            reasons.append(f"Compiled libbpf shim '{shim_path}' not found (run `make -C ebpf`).")

    return {
        "supported": len(reasons) == 0,
        "os": sys_name,
        "release": platform.release(),
        "reasons": reasons,
    }


def detect_host_mnt_namespace() -> int:
    """Reads PID 1's mount namespace inode on Linux; returns standard init_mnt_ns fallback otherwise."""
    try:
        link = os.readlink("/proc/1/ns/mnt")
        m = re.search(r"\[(\d+)\]", link)
        if m:
            return int(m.group(1))
    except OSError:
        pass
    return 4026531840


def resolve_container_from_proc(pid: int, cache: Optional[Dict[int, Optional[str]]] = None) -> Optional[str]:
    """
    Resolves Kubernetes/Docker/containerd container ID from /proc/<pid>/cgroup on Linux.
    Returns None for host processes or when /proc is unavailable.
    """
    if cache is not None and pid in cache:
        return cache[pid]

    cgroup_path = f"/proc/{pid}/cgroup"
    container_id: Optional[str] = None
    try:
        with open(cgroup_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        # Match CRI-O / containerd / docker 64-hex container IDs
        m = re.search(r"(?:docker-|cri-containerd-|crio-|libpod-)([0-9a-f]{12,64})", content)
        if not m:
            m = re.search(r"/([0-9a-f]{64})(?:\.scope)?\s*$", content, re.MULTILINE)
        if m:
            container_id = m.group(1)[:12]
    except OSError:
        container_id = None

    if cache is not None:
        if len(cache) > 4096:
            cache.clear()
        cache[pid] = container_id
    return container_id


class EventReorderBuffer:
    """
    Small bounded min-heap reorder window keyed by (timestamp_ns, seq_no) to guarantee
    causal chronological ordering across multi-CPU ring-buffer submissions.
    """

    def __init__(self, max_buffer: int = 64):
        self.max_buffer = max_buffer
        self._heap: List[Tuple[int, int, int, SysEvent]] = []
        self._counter = 0
        self._last_emitted_ts = 0

    def push(self, event: SysEvent) -> List[SysEvent]:
        self._counter += 1
        heapq.heappush(self._heap, (event.timestamp_ns, event.seq_no, self._counter, event))
        emitted: List[SysEvent] = []
        while len(self._heap) > self.max_buffer:
            _, _, _, ev = heapq.heappop(self._heap)
            emitted.append(ev)
        return emitted

    def flush(self) -> List[SysEvent]:
        emitted: List[SysEvent] = []
        while self._heap:
            _, _, _, ev = heapq.heappop(self._heap)
            emitted.append(ev)
        return emitted


class EbpfRingBufferCollector:
    """
    Userspace collector attaching ebpf/probes.bpf.o via libebpf_collector.so.
    Supports both live Linux ringbuf polling and deterministic binary stream decoding
    for offline ABI/telemetry verification.
    """

    def __init__(
        self,
        bpf_obj_path: str = "ebpf/probes.bpf.o",
        shim_path: str = "ebpf/libebpf_collector.so",
        host_mnt_ns: Optional[int] = None,
        reorder_window: int = 16,
    ):
        self.bpf_obj_path = bpf_obj_path
        self.shim_path = shim_path
        self.host_mnt_ns = host_mnt_ns if host_mnt_ns is not None else detect_host_mnt_namespace()
        self.stats = CollectorStats(telemetry_source="ebpf_kernel")
        self._reorder = EventReorderBuffer(max_buffer=reorder_window)
        self._container_cache: Dict[int, Optional[str]] = {}
        self._lib = None
        self._ctx = None
        self._c_callback = None
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._handler: Optional[Callable[[SysEvent], None]] = None

    def decode_record(self, raw_bytes: bytes, resolve_proc: bool = False) -> Optional[SysEvent]:
        """Decodes a single ring-buffer record into a SysEvent and updates stats."""
        try:
            event = SysEvent.from_bytes(
                raw_bytes,
                host_mnt_ns=self.host_mnt_ns,
                telemetry_source="ebpf_kernel",
            )
        except Exception:
            self.stats.decode_errors += 1
            return None

        if resolve_proc and event.pid > 0:
            cid = resolve_container_from_proc(event.pid, cache=self._container_cache)
            if cid:
                event.container_id = cid

        if event.timestamp_ns < self.stats.last_timestamp_ns:
            self.stats.reordered_events += 1
        self.stats.last_timestamp_ns = max(self.stats.last_timestamp_ns, event.timestamp_ns)
        self.stats.events_received += 1
        return event

    def ingest_raw_record(
        self,
        raw_bytes: bytes,
        handler: Callable[[SysEvent], None],
        resolve_proc: bool = False,
    ):
        """Decodes a raw ringbuf payload and emits in timestamp-ordered sequence."""
        event = self.decode_record(raw_bytes, resolve_proc=resolve_proc)
        if event is None:
            return
        for ordered_ev in self._reorder.push(event):
            self.stats.events_dispatched += 1
            handler(ordered_ev)

    def flush_ordered(self, handler: Callable[[SysEvent], None]):
        """Flushes all remaining buffered events in chronological order."""
        for ordered_ev in self._reorder.flush():
            self.stats.events_dispatched += 1
            handler(ordered_ev)

    def start(self, handler: Callable[[SysEvent], None], poll_timeout_ms: int = 100):
        """
        Loads the compiled BPF object and starts polling the kernel ring buffer.
        Raises KernelTelemetryUnavailableError if host environment does not support eBPF.
        """
        env = check_ebpf_environment(self.bpf_obj_path, self.shim_path)
        if not env["supported"]:
            raise KernelTelemetryUnavailableError("; ".join(env["reasons"]))

        self._handler = handler
        self._stop_event.clear()

        self._lib = ctypes.CDLL(self.shim_path)
        CB_FUNC = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_size_t)

        def _on_event(data_ptr, size):
            if not data_ptr or size < ctypes.sizeof(RawSysEvent):
                self.stats.decode_errors += 1
                return
            buf = ctypes.string_at(data_ptr, ctypes.sizeof(RawSysEvent))
            if self._handler:
                self.ingest_raw_record(buf, self._handler, resolve_proc=True)

        self._c_callback = CB_FUNC(_on_event)

        self._lib.ebpf_collector_open.argtypes = [ctypes.c_char_p, CB_FUNC]
        self._lib.ebpf_collector_open.restype = ctypes.c_void_p
        self._lib.ebpf_collector_poll.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self._lib.ebpf_collector_poll.restype = ctypes.c_int
        self._lib.ebpf_collector_get_stats.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64),
        ]
        self._lib.ebpf_collector_get_stats.restype = ctypes.c_int
        self._lib.ebpf_collector_close.argtypes = [ctypes.c_void_p]
        self._lib.ebpf_collector_close.restype = None

        ctx = self._lib.ebpf_collector_open(self.bpf_obj_path.encode("utf-8"), self._c_callback)
        if not ctx:
            raise KernelTelemetryUnavailableError(
                f"ebpf_collector_open failed loading '{self.bpf_obj_path}'. Check kernel dmesg/BTF/capabilities."
            )

        self._ctx = ctx
        self.stats.is_running = True

        def _poll_loop():
            while not self._stop_event.is_set():
                rc = self._lib.ebpf_collector_poll(self._ctx, poll_timeout_ms)
                if rc < 0 and not self._stop_event.is_set():
                    time.sleep(0.01)
                self._sync_kernel_stats()

        self._thread = threading.Thread(target=_poll_loop, daemon=True, name="ebpf-ringbuf-poller")
        self._thread.start()

    def _sync_kernel_stats(self):
        if not self._lib or not self._ctx:
            return
        sub = ctypes.c_uint64(0)
        drp = ctypes.c_uint64(0)
        if self._lib.ebpf_collector_get_stats(self._ctx, ctypes.byref(sub), ctypes.byref(drp)) == 0:
            self.stats.kernel_events_submitted = int(sub.value)
            self.stats.kernel_events_dropped = int(drp.value)

    def stop(self):
        """Stops polling, flushes buffered events, and destroys all kernel BPF links cleanly."""
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        if self._handler:
            self.flush_ordered(self._handler)
        if self._lib and self._ctx:
            self._sync_kernel_stats()
            self._lib.ebpf_collector_close(self._ctx)
        self._ctx = None
        self.stats.is_running = False
