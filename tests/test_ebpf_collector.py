import ctypes
import os
import re
import sys
import unittest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from daemon.ebpf_collector import (
    EbpfRingBufferCollector,
    KernelTelemetryUnavailableError,
    check_ebpf_environment,
)
from daemon.events import EventType, RawSysEvent, SysEvent


class TestEbpfCollectorAndABI(unittest.TestCase):

    def test_c_header_and_ctypes_struct_parity(self):
        """Verifies RawSysEvent matches ebpf/probes.h exact 224-byte zero-padding layout."""
        self.assertEqual(ctypes.sizeof(RawSysEvent), 224)

        probes_h = os.path.join(BASE_DIR, "ebpf", "probes.h")
        with open(probes_h, "r", encoding="utf-8") as f:
            header_src = f.read()

        self.assertIn("_Static_assert(sizeof(struct sys_event_t) == 224", header_src)
        # Ensure field order in probes.h matches RawSysEvent._fields_
        struct_block = header_src.split("struct sys_event_t {", 1)[1].split("};", 1)[0]
        c_fields = re.findall(r"(?:__u\d+|char)\s+(\w+)(?:\[[^\]]+\])?;", struct_block)
        py_fields = [name for name, _ in RawSysEvent._fields_]
        self.assertEqual(c_fields, py_fields)

    def test_binary_roundtrip_and_nul_string_truncation(self):
        raw = RawSysEvent()
        raw.timestamp_ns = 1700000000123456
        raw.cap_effective = 0x0000000000200000
        raw.bytes_transferred = 4096
        raw.cgroup_id = 987654321
        raw.pid = 2048
        raw.tgid = 2048
        raw.ppid = 1024
        raw.uid = 0
        raw.gid = 0
        raw.mnt_ns_id = 4026531840
        raw.pid_ns_id = 4026531840
        raw.net_ns_id = 4026531840
        raw.target_pid = 512
        raw.flags = 4
        raw.event_type = EventType.PTRACE
        raw.sub_type = 4
        raw.seq_no = 77
        # Simulate unzeroed tail bytes after NUL terminator using exact struct field offsets
        ctypes.memmove(ctypes.addressof(raw) + RawSysEvent.comm.offset, b"gdb\x00GARBAGE_TAIL", 16)
        ctypes.memmove(ctypes.addressof(raw) + RawSysEvent.target_path.offset, b"/proc/1/ns/mnt\x00TAIL", 19)

        blob = bytes(raw)
        self.assertEqual(len(blob), 224)

        ev = SysEvent.from_bytes(blob, host_mnt_ns=4026531840, telemetry_source="ebpf_kernel")
        self.assertEqual(ev.comm, "gdb")
        self.assertEqual(ev.target_path, "/proc/1/ns/mnt")
        self.assertEqual(ev.event_type, EventType.PTRACE)
        self.assertEqual(ev.cap_effective, 0x200000)
        self.assertEqual(ev.cgroup_id, 987654321)
        self.assertEqual(ev.seq_no, 77)
        self.assertTrue(ev.is_host_ns)
        self.assertEqual(ev.telemetry_source, "ebpf_kernel")

    def test_ringbuf_reordering_and_error_handling(self):
        collector = EbpfRingBufferCollector(host_mnt_ns=4026531840, reorder_window=4)
        dispatched = []

        # Out-of-order timestamps + sequence numbers
        for ts, seq, pid in [(300, 3, 103), (100, 1, 101), (200, 2, 102), (400, 4, 104)]:
            raw = RawSysEvent(timestamp_ns=ts, seq_no=seq, pid=pid, event_type=EventType.EXECVE)
            collector.ingest_raw_record(bytes(raw), dispatched.append)

        # Truncated buffer increments decode_errors cleanly
        collector.ingest_raw_record(b"\x01\x02\x03", dispatched.append)
        collector.flush_ordered(dispatched.append)

        self.assertEqual([e.timestamp_ns for e in dispatched], [100, 200, 300, 400])
        self.assertEqual(collector.stats.events_received, 4)
        self.assertEqual(collector.stats.events_dispatched, 4)
        self.assertEqual(collector.stats.decode_errors, 1)
        self.assertGreaterEqual(collector.stats.reordered_events, 1)

    def test_non_linux_environment_fails_explicitly(self):
        env = check_ebpf_environment(
            bpf_obj_path=os.path.join(BASE_DIR, "ebpf", "probes.bpf.o"),
            shim_path=os.path.join(BASE_DIR, "ebpf", "libebpf_collector.so"),
        )
        if not env["supported"]:
            collector = EbpfRingBufferCollector()
            with self.assertRaises(KernelTelemetryUnavailableError):
                collector.start(lambda _: None)


if __name__ == "__main__":
    unittest.main()
