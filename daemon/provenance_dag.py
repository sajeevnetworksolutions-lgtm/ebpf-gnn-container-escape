"""
eBPF-GNN: Dynamic System Provenance Directed Acyclic Graph (DAG) Constructor
Builds, maintains, and reduces causal provenance graphs from kernel telemetry.
"""

import time
import numpy as np
import networkx as nx
from typing import Dict, List, Tuple, Set, Optional
from daemon.events import SysEvent, EventType


class EntityType:
    PROCESS = 0
    FILE = 1
    SOCKET = 2
    NAMESPACE = 3


class ProvenanceDAG:
    """
    Maintains a streaming Directed Acyclic Graph (DAG) of system interactions:
    G_t = (V_t, E_t, phi_V, phi_E)
    """

    def __init__(self, time_window_ns: int = 15_000_000_000, host_ns_id: int = 4026531840):
        self.graph = nx.MultiDiGraph()
        self.time_window_ns = time_window_ns  # 15 seconds window
        self.host_ns_id = host_ns_id
        self.node_metadata: Dict[str, dict] = {}
        self.pid_to_node: Dict[int, str] = {}

    def _get_process_node_id(self, pid: int) -> str:
        return f"proc_{pid}"

    def _get_file_node_id(self, path: str) -> str:
        return f"file_{path}"

    def _get_ns_node_id(self, ns_id: int) -> str:
        return f"ns_{ns_id}"

    def _get_socket_node_id(self, pid: int, sock_info: str) -> str:
        return f"sock_{pid}_{sock_info}"

    def add_event(self, event: SysEvent):
        """Processes a kernel event and updates the provenance DAG."""
        proc_node = self._get_process_node_id(event.pid)
        is_host_ns = (event.mnt_ns_id == self.host_ns_id)

        # 1. Register or update Process entity
        if proc_node not in self.graph:
            self.graph.add_node(
                proc_node,
                entity_type=EntityType.PROCESS,
                comm=event.comm,
                uid=event.uid,
                gid=event.gid,
                cap_effective=event.cap_effective,
                mnt_ns_id=event.mnt_ns_id,
                pid_ns_id=event.pid_ns_id,
                is_host_ns=is_host_ns,
                created_ts=event.timestamp_ns,
                last_active_ts=event.timestamp_ns,
                pod_name=event.pod_name or "unknown",
            )
            self.pid_to_node[event.pid] = proc_node
        else:
            self.graph.nodes[proc_node]["last_active_ts"] = event.timestamp_ns
            self.graph.nodes[proc_node]["cap_effective"] = event.cap_effective
            self.graph.nodes[proc_node]["mnt_ns_id"] = event.mnt_ns_id
            self.graph.nodes[proc_node]["is_host_ns"] = is_host_ns

        # 2. Track parent-child process relationship (CLONE / FORK)
        if event.ppid > 0 and event.ppid != event.pid:
            parent_node = self._get_process_node_id(event.ppid)
            if parent_node in self.graph and not self.graph.has_edge(parent_node, proc_node):
                self.graph.add_edge(
                    parent_node,
                    proc_node,
                    event_type=EventType.CLONE,
                    action="CLONE",
                    timestamp_ns=event.timestamp_ns,
                    bytes=0,
                )

        # 3. Handle specific Syscall types
        if event.event_type == EventType.EXECVE:
            bin_node = self._get_file_node_id(event.target_path)
            if bin_node not in self.graph:
                self.graph.add_node(
                    bin_node,
                    entity_type=EntityType.FILE,
                    path=event.target_path,
                    created_ts=event.timestamp_ns,
                    last_active_ts=event.timestamp_ns,
                    is_host_ns=is_host_ns,
                    uid=0,
                    gid=0,
                    cap_effective=0,
                    mnt_ns_id=event.mnt_ns_id,
                )
            self.graph.add_edge(
                proc_node,
                bin_node,
                event_type=EventType.EXECVE,
                action="EXECVE",
                timestamp_ns=event.timestamp_ns,
                bytes=0,
            )

        elif event.event_type == EventType.SETNS:
            target_ns_id = event.sub_type or self.host_ns_id
            ns_node = self._get_ns_node_id(target_ns_id)
            if ns_node not in self.graph:
                self.graph.add_node(
                    ns_node,
                    entity_type=EntityType.NAMESPACE,
                    ns_id=target_ns_id,
                    created_ts=event.timestamp_ns,
                    last_active_ts=event.timestamp_ns,
                    is_host_ns=(target_ns_id == self.host_ns_id),
                    uid=0,
                    gid=0,
                    cap_effective=0,
                    mnt_ns_id=target_ns_id,
                )
            self.graph.add_edge(
                proc_node,
                ns_node,
                event_type=EventType.SETNS,
                action="SETNS",
                timestamp_ns=event.timestamp_ns,
                bytes=0,
            )

        elif event.event_type == EventType.VFS_WRITE:
            file_node = self._get_file_node_id(event.target_path)
            if file_node not in self.graph:
                self.graph.add_node(
                    file_node,
                    entity_type=EntityType.FILE,
                    path=event.target_path,
                    created_ts=event.timestamp_ns,
                    last_active_ts=event.timestamp_ns,
                    is_host_ns=is_host_ns,
                    uid=0,
                    gid=0,
                    cap_effective=0,
                    mnt_ns_id=event.mnt_ns_id,
                )
            self.graph.add_edge(
                proc_node,
                file_node,
                event_type=EventType.VFS_WRITE,
                action="WRITE",
                timestamp_ns=event.timestamp_ns,
                bytes=event.bytes_transferred,
            )

        elif event.event_type == EventType.PTRACE:
            target_proc_node = self._get_process_node_id(event.target_pid)
            if target_proc_node not in self.graph:
                self.graph.add_node(
                    target_proc_node,
                    entity_type=EntityType.PROCESS,
                    comm="host_target",
                    uid=0,
                    gid=0,
                    cap_effective=0,
                    mnt_ns_id=self.host_ns_id,
                    pid_ns_id=self.host_ns_id,
                    is_host_ns=True,
                    created_ts=event.timestamp_ns,
                    last_active_ts=event.timestamp_ns,
                    pod_name="host",
                )
            self.graph.add_edge(
                proc_node,
                target_proc_node,
                event_type=EventType.PTRACE,
                action="PTRACE_INJECT",
                timestamp_ns=event.timestamp_ns,
                bytes=event.bytes_transferred,
            )

        elif event.event_type == EventType.SOCK_CREATE:
            sock_node = self._get_socket_node_id(event.pid, str(event.sub_type))
            if sock_node not in self.graph:
                self.graph.add_node(
                    sock_node,
                    entity_type=EntityType.SOCKET,
                    created_ts=event.timestamp_ns,
                    last_active_ts=event.timestamp_ns,
                    is_host_ns=is_host_ns,
                    uid=event.uid,
                    gid=event.gid,
                    cap_effective=0,
                    mnt_ns_id=event.mnt_ns_id,
                )
            self.graph.add_edge(
                proc_node,
                sock_node,
                event_type=EventType.SOCK_CREATE,
                action="SOCK_CREATE",
                timestamp_ns=event.timestamp_ns,
                bytes=event.bytes_transferred,
            )

    def extract_causal_subgraph(self, root_pid: int, max_depth: int = 3) -> Optional[nx.MultiDiGraph]:
        """
        Extracts the causal subgraph around a target process (both ancestors and descendants).
        """
        root_node = self._get_process_node_id(root_pid)
        if root_node not in self.graph:
            return None

        # Gather ego network (2-hop neighborhood in directed sense)
        subgraph_nodes: Set[str] = {root_node}

        # Ancestors (causal provenance / what led to this)
        ancestors = set()
        try:
            ancestors = nx.ancestors(self.graph, root_node)
            subgraph_nodes.update(ancestors)
        except Exception:
            pass

        # Actions performed by causal ancestors (e.g. parent wrote to sensitive file or swapped namespace)
        for anc in ancestors:
            for succ in self.graph.successors(anc):
                subgraph_nodes.add(succ)

        # Descendants (consequences / forward execution)
        try:
            descendants = nx.descendants(self.graph, root_node)
            subgraph_nodes.update(descendants)
        except Exception:
            pass

        # Immediate neighbors
        for succ in self.graph.successors(root_node):
            subgraph_nodes.add(succ)
        for pred in self.graph.predecessors(root_node):
            subgraph_nodes.add(pred)

        subgraph = self.graph.subgraph(subgraph_nodes).copy()
        return subgraph

    def prune_stale_nodes(self, current_ts_ns: int):
        """Discards nodes inactive beyond the sliding time window."""
        cutoff = current_ts_ns - self.time_window_ns
        stale_nodes = [
            n for n, data in self.graph.nodes(data=True)
            if data.get("last_active_ts", 0) < cutoff
        ]
        self.graph.remove_nodes_from(stale_nodes)
        # Clean lookup dictionary
        self.pid_to_node = {
            pid: node for pid, node in self.pid_to_node.items()
            if node in self.graph
        }
