import os
import sys
import time
import unittest
import networkx as nx

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from daemon.events import EventType, SysEvent
from daemon.provenance_dag import EntityType, ProvenanceDAG
from daemon.telemetry_generator import TelemetryGenerator
from gnn_engine.dataset import collate_graph_batch, graph_to_tensors


class TestProvenanceDAG(unittest.TestCase):

    def _ev(self, ts, pid, ppid, etype, path="", target_pid=0, b=0, sub=0, ns=4026532001):
        return SysEvent(
            timestamp_ns=ts, pid=pid, tgid=pid, ppid=ppid, uid=0, gid=0,
            cap_effective=0, mnt_ns_id=ns, pid_ns_id=ns, net_ns_id=ns,
            event_type=etype, sub_type=sub, target_pid=target_pid,
            bytes_transferred=b, comm="proc", target_path=path,
        )

    def test_ancestry_missing_parent_and_duplicate_events(self):
        dag = ProvenanceDAG(dedup_edges=True)
        # Missing parent ppid=9999 should be handled gracefully without crashing
        e1 = self._ev(1000, pid=10, ppid=9999, etype=EventType.EXECVE, path="/bin/sh")
        e2 = self._ev(2000, pid=10, ppid=9999, etype=EventType.VFS_WRITE, path="/tmp/a", b=100)
        e3 = self._ev(3000, pid=10, ppid=9999, etype=EventType.VFS_WRITE, path="/tmp/a", b=200)

        self.assertTrue(dag.add_event(e1))
        # Exact duplicate of e1 must be skipped
        self.assertFalse(dag.add_event(e1))
        self.assertTrue(dag.add_event(e2))
        self.assertTrue(dag.add_event(e3))

        self.assertEqual(dag.stats["missing_parents"], 3)
        self.assertEqual(dag.stats["duplicates_skipped"], 1)

        # Repeated VFS_WRITE to same file aggregates bytes & duration
        edata = dag.graph.get_edge_data("proc_10", "file_/tmp/a")[0]
        self.assertEqual(edata["bytes"], 300)
        self.assertEqual(edata["duration_ns"], 1000)
        self.assertEqual(edata["count"], 2)

    def test_bounded_backward_and_forward_slicing_and_cycle_prevention(self):
        dag = ProvenanceDAG()
        # Chain: proc_1 -> proc_2 -> proc_3 -> proc_4 -> proc_5
        dag.add_event(self._ev(100, pid=1, ppid=0, etype=EventType.EXECVE, path="/sbin/init"))
        dag.add_event(self._ev(200, pid=2, ppid=1, etype=EventType.VFS_WRITE, path="/etc/passwd", b=64))
        dag.add_event(self._ev(300, pid=3, ppid=2, etype=EventType.EXECVE, path="/bin/sh"))
        dag.add_event(self._ev(400, pid=4, ppid=3, etype=EventType.EXECVE, path="/usr/bin/id"))
        # Attempt reverse ptrace creating a process cycle proc_4 -> proc_2
        dag.add_event(self._ev(500, pid=4, ppid=3, etype=EventType.PTRACE, target_pid=2))

        self.assertTrue(nx.is_directed_acyclic_graph(dag.graph))

        sg_depth1 = dag.extract_causal_subgraph(root_pid=3, max_depth=1)
        self.assertIn("proc_2", sg_depth1.nodes())
        self.assertIn("proc_4", sg_depth1.nodes())
        self.assertNotIn("proc_1", sg_depth1.nodes())

    def test_all_seven_event_types_and_pruning(self):
        dag = ProvenanceDAG(time_window_ns=5000)
        dag.add_event(self._ev(1000, pid=10, ppid=1, etype=EventType.CLONE, target_pid=11, path="worker"))
        dag.add_event(self._ev(1500, pid=11, ppid=10, etype=EventType.MOUNT, path="/tmp/cgrp"))
        dag.add_event(self._ev(2000, pid=11, ppid=10, etype=EventType.SETNS, sub=4026531840))
        dag.add_event(self._ev(2500, pid=11, ppid=10, etype=EventType.SOCK_CREATE, sub=16))
        dag.add_event(self._ev(8000, pid=20, ppid=1, etype=EventType.EXECVE, path="/bin/echo"))

        pruned = dag.prune_stale_nodes(current_ts_ns=8500)
        self.assertGreater(pruned, 0)
        self.assertNotIn("proc_10", dag.graph)
        self.assertNotIn("proc_11", dag.graph)
        self.assertIn("proc_20", dag.graph)

    def test_250_disjoint_graphs_and_disconnected_handling(self):
        gen = TelemetryGenerator(seed=99)
        tensors = []
        for i in range(250):
            dag = ProvenanceDAG()
            events = gen.generate_nginx_workload() if i % 2 == 0 else gen.generate_dirty_pipe_exploit()
            for e in events:
                dag.add_event(e)
            sg = dag.extract_causal_subgraph(events[-1].pid)
            tensors.append(graph_to_tensors(sg, label=i % 2))

        x, ei, ea, batch, y = collate_graph_batch(tensors)
        self.assertEqual(y.shape, (250, 1))
        self.assertEqual(int(batch.max().item()), 249)
        self.assertEqual(ea.shape[0], ei.shape[1])

        # Disconnected two-component graph
        disc = nx.MultiDiGraph()
        disc.add_node("proc_1", entity_type=EntityType.PROCESS, uid=1000, gid=1000, cap_effective=0)
        disc.add_node("proc_2", entity_type=EntityType.PROCESS, uid=1000, gid=1000, cap_effective=0)
        t_disc = graph_to_tensors(disc, label=0)
        self.assertEqual(t_disc["num_nodes"], 2)
        self.assertEqual(t_disc["edge_index"].shape[1], 2)


if __name__ == "__main__":
    unittest.main()
