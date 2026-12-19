"""
eBPF-GNN: Dynamic System Provenance Directed Acyclic Graph (DAG) Constructor
Builds, maintains, deduplicates, slices, and prunes causal provenance graphs:
G_t = (V_t, E_t, phi_V, phi_E)
"""

from collections import deque
from typing import Dict, Optional, Set, Tuple
import networkx as nx
from daemon.events import SysEvent, EventType


class EntityType:
    PROCESS = 0
    FILE = 1
    SOCKET = 2
    NAMESPACE = 3


HOST_CONTROL_PATHS = (
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/sys/fs/cgroup/release_agent",
    "/sys/fs/cgroup/cgroup.procs",
    "/proc/1/ns/",
)


class ProvenanceDAG:
    """
    Maintains a streaming Directed Acyclic Graph (DAG) of system interactions:
    G_t = (V_t, E_t, phi_V, phi_E)
    """

    def __init__(
        self,
        time_window_ns: int = 15_000_000_000,
        host_ns_id: int = 4026531840,
        dedup_edges: bool = True,
        max_seen_cache: int = 50_000,
        preserve_host_target_ns: bool = False,
    ):
        self.graph = nx.MultiDiGraph()
        self.time_window_ns = time_window_ns
        self.host_ns_id = host_ns_id
        self.dedup_edges = dedup_edges
        self.max_seen_cache = max_seen_cache
        self.preserve_host_target_ns = preserve_host_target_ns
        self.pid_to_node: Dict[int, str] = {}
        self._seen_events: Set[Tuple] = set()
        self.stats = {
            "events_processed": 0,
            "duplicates_skipped": 0,
            "missing_parents": 0,
            "nodes_pruned": 0,
        }

    def _resolve_target_ns(self, path: str, proc_is_host: bool, proc_mnt_ns: int) -> Tuple[bool, int]:
        """
        Determines target entity namespace without conflating every sensitive path with host-NS.
        When preserve_host_target_ns is True, only genuine shared host runtime/control sockets
        and kernel cgroup/ns interfaces carry intrinsic host_ns provenance.
        """
        if not self.preserve_host_target_ns:
            return proc_is_host, proc_mnt_ns
        if path and any(path.startswith(prefix) or path == prefix for prefix in HOST_CONTROL_PATHS):
            return True, self.host_ns_id
        return proc_is_host, proc_mnt_ns

    def _upsert_artifact_node(
        self,
        node_id: str,
        entity_type: int,
        path: str,
        event: SysEvent,
        proc_is_host: bool,
        **extra_attrs,
    ) -> None:
        tgt_is_host, tgt_ns = self._resolve_target_ns(path, proc_is_host, event.mnt_ns_id)
        if node_id not in self.graph:
            self.graph.add_node(
                node_id,
                entity_type=entity_type,
                path=path,
                created_ts=event.timestamp_ns,
                last_active_ts=event.timestamp_ns,
                is_host_ns=tgt_is_host,
                mnt_ns_id=tgt_ns,
                **extra_attrs,
            )
        else:
            ndata = self.graph.nodes[node_id]
            ndata["last_active_ts"] = max(ndata.get("last_active_ts", 0), event.timestamp_ns)
            if self.preserve_host_target_ns and tgt_is_host:
                ndata["is_host_ns"] = True
                ndata["mnt_ns_id"] = self.host_ns_id

    def _get_process_node_id(self, pid: int) -> str:
        return f"proc_{pid}"

    def _get_file_node_id(self, path: str) -> str:
        return f"file_{path or '<unknown>'}"

    def _get_ns_node_id(self, ns_id: int) -> str:
        return f"ns_{ns_id}"

    def _get_socket_node_id(self, pid: int, sock_info: str) -> str:
        return f"sock_{pid}_{sock_info}"

    def _upsert_edge(
        self,
        src: str,
        dst: str,
        event_type: EventType,
        action: str,
        timestamp_ns: int,
        bytes_transferred: int = 0,
    ):
        """
        Adds or aggregates a directed causal edge between src and dst while preserving
        temporal ordering and preventing cycles between process entities.
        """
        # Enforce acyclicity between process-to-process edges
        if src == dst:
            return
        if self.graph.nodes[src].get("entity_type") == EntityType.PROCESS and self.graph.nodes[dst].get("entity_type") == EntityType.PROCESS:
            if nx.has_path(self.graph, dst, src):
                return

        if self.dedup_edges and self.graph.has_edge(src, dst):
            edge_dict = self.graph.get_edge_data(src, dst)
            for key, edata in edge_dict.items():
                if edata.get("action") == action:
                    first_ts = min(edata.get("first_ts_ns", timestamp_ns), timestamp_ns)
                    last_ts = max(edata.get("timestamp_ns", timestamp_ns), timestamp_ns)
                    edata["first_ts_ns"] = first_ts
                    edata["timestamp_ns"] = last_ts
                    edata["duration_ns"] = max(0, last_ts - first_ts)
                    edata["bytes"] = edata.get("bytes", 0) + bytes_transferred
                    edata["count"] = edata.get("count", 1) + 1
                    return

        self.graph.add_edge(
            src,
            dst,
            event_type=event_type,
            action=action,
            first_ts_ns=timestamp_ns,
            timestamp_ns=timestamp_ns,
            duration_ns=0,
            bytes=bytes_transferred,
            count=1,
        )

    def add_event(self, event: SysEvent) -> bool:
        """
        Processes a kernel/synthetic event and updates the provenance DAG.
        Returns True if the event modified the graph, False if skipped as an exact duplicate.
        """
        sig = (
            event.timestamp_ns,
            event.pid,
            int(event.event_type),
            event.sub_type,
            event.target_pid,
            event.bytes_transferred,
            event.target_path,
        )
        if sig in self._seen_events:
            self.stats["duplicates_skipped"] += 1
            return False

        if len(self._seen_events) >= self.max_seen_cache:
            self._seen_events.clear()
        self._seen_events.add(sig)
        self.stats["events_processed"] += 1

        proc_node = self._get_process_node_id(event.pid)
        is_host_ns = (event.mnt_ns_id == self.host_ns_id and self.host_ns_id != 0) or event.is_host_ns

        # 1. Register or update Process entity
        if proc_node not in self.graph:
            self.graph.add_node(
                proc_node,
                entity_type=EntityType.PROCESS,
                pid=event.pid,
                ppid=event.ppid,
                comm=event.comm,
                uid=event.uid,
                gid=event.gid,
                cap_effective=event.cap_effective,
                mnt_ns_id=event.mnt_ns_id,
                pid_ns_id=event.pid_ns_id,
                net_ns_id=event.net_ns_id,
                is_host_ns=is_host_ns,
                created_ts=event.timestamp_ns,
                last_active_ts=event.timestamp_ns,
                pod_name=event.pod_name or "unknown",
                container_id=event.container_id or "",
            )
            self.pid_to_node[event.pid] = proc_node
        else:
            node_data = self.graph.nodes[proc_node]
            node_data["last_active_ts"] = max(node_data.get("last_active_ts", 0), event.timestamp_ns)
            node_data["uid"] = min(node_data.get("uid", event.uid), event.uid)
            node_data["cap_effective"] = node_data.get("cap_effective", 0) | event.cap_effective
            node_data["mnt_ns_id"] = event.mnt_ns_id
            node_data["is_host_ns"] = node_data.get("is_host_ns", False) or is_host_ns
            if event.comm:
                node_data["comm"] = event.comm

        # 2. Track parent-child process ancestry (missing parent handled gracefully)
        if event.ppid > 0 and event.ppid != event.pid:
            parent_node = self._get_process_node_id(event.ppid)
            if parent_node in self.graph:
                self._upsert_edge(
                    parent_node,
                    proc_node,
                    event_type=EventType.CLONE,
                    action="CLONE",
                    timestamp_ns=event.timestamp_ns,
                    bytes_transferred=0,
                )
            else:
                self.stats["missing_parents"] += 1

        # 3. Handle syscall event types
        if event.event_type == EventType.CLONE and event.target_pid > 0 and event.target_pid != event.pid:
            child_node = self._get_process_node_id(event.target_pid)
            if child_node not in self.graph:
                self.graph.add_node(
                    child_node,
                    entity_type=EntityType.PROCESS,
                    pid=event.target_pid,
                    ppid=event.pid,
                    comm=event.target_path or event.comm,
                    uid=event.uid,
                    gid=event.gid,
                    cap_effective=event.cap_effective,
                    mnt_ns_id=event.mnt_ns_id,
                    pid_ns_id=event.pid_ns_id,
                    net_ns_id=event.net_ns_id,
                    is_host_ns=is_host_ns,
                    created_ts=event.timestamp_ns,
                    last_active_ts=event.timestamp_ns,
                    pod_name=event.pod_name or "unknown",
                    container_id=event.container_id or "",
                )
                self.pid_to_node[event.target_pid] = child_node
            self._upsert_edge(
                proc_node,
                child_node,
                event_type=EventType.CLONE,
                action="CLONE",
                timestamp_ns=event.timestamp_ns,
                bytes_transferred=0,
            )

        elif event.event_type == EventType.EXECVE:
            bin_node = self._get_file_node_id(event.target_path)
            self._upsert_artifact_node(
                bin_node,
                EntityType.FILE,
                event.target_path,
                event,
                is_host_ns,
                uid=0,
                gid=0,
                cap_effective=0,
            )
            self._upsert_edge(
                proc_node,
                bin_node,
                event_type=EventType.EXECVE,
                action="EXECVE",
                timestamp_ns=event.timestamp_ns,
                bytes_transferred=0,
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
            else:
                self.graph.nodes[ns_node]["last_active_ts"] = max(
                    self.graph.nodes[ns_node].get("last_active_ts", 0), event.timestamp_ns
                )
            self._upsert_edge(
                proc_node,
                ns_node,
                event_type=EventType.SETNS,
                action="SETNS",
                timestamp_ns=event.timestamp_ns,
                bytes_transferred=0,
            )

        elif event.event_type == EventType.VFS_WRITE:
            file_node = self._get_file_node_id(event.target_path)
            self._upsert_artifact_node(
                file_node,
                EntityType.FILE,
                event.target_path,
                event,
                is_host_ns,
                uid=0,
                gid=0,
                cap_effective=0,
            )
            self._upsert_edge(
                proc_node,
                file_node,
                event_type=EventType.VFS_WRITE,
                action="WRITE",
                timestamp_ns=event.timestamp_ns,
                bytes_transferred=event.bytes_transferred,
            )

        elif event.event_type == EventType.PTRACE:
            target_proc_node = self._get_process_node_id(event.target_pid)
            if target_proc_node not in self.graph:
                self.graph.add_node(
                    target_proc_node,
                    entity_type=EntityType.PROCESS,
                    pid=event.target_pid,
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
            else:
                self.graph.nodes[target_proc_node]["last_active_ts"] = max(
                    self.graph.nodes[target_proc_node].get("last_active_ts", 0), event.timestamp_ns
                )
            self._upsert_edge(
                proc_node,
                target_proc_node,
                event_type=EventType.PTRACE,
                action="PTRACE_INJECT",
                timestamp_ns=event.timestamp_ns,
                bytes_transferred=event.bytes_transferred,
            )

        elif event.event_type == EventType.SOCK_CREATE:
            sock_node = self._get_socket_node_id(event.pid, str(event.sub_type))
            sock_path = event.target_path or f"af_{event.sub_type}"
            self._upsert_artifact_node(
                sock_node,
                EntityType.SOCKET,
                sock_path,
                event,
                is_host_ns,
                sock_family=event.sub_type,
                uid=event.uid,
                gid=event.gid,
                cap_effective=0,
            )
            self._upsert_edge(
                proc_node,
                sock_node,
                event_type=EventType.SOCK_CREATE,
                action="SOCK_CREATE",
                timestamp_ns=event.timestamp_ns,
                bytes_transferred=event.bytes_transferred,
            )

        elif event.event_type == EventType.MOUNT:
            mount_node = self._get_file_node_id(event.target_path)
            self._upsert_artifact_node(
                mount_node,
                EntityType.FILE,
                event.target_path,
                event,
                is_host_ns,
                uid=0,
                gid=0,
                cap_effective=0,
            )
            self._upsert_edge(
                proc_node,
                mount_node,
                event_type=EventType.MOUNT,
                action="MOUNT",
                timestamp_ns=event.timestamp_ns,
                bytes_transferred=0,
            )

        return True

    def extract_causal_subgraph(
        self,
        root_pid: int,
        max_depth: int = 3,
        max_nodes: int = 128,
    ) -> Optional[nx.MultiDiGraph]:
        """
        Extracts a bounded backward+forward causal subgraph around a target process.
        - Backward slice: walks predecessors up to max_depth and includes direct syscall
          targets of those causal ancestors.
        - Forward slice: walks descendants up to max_depth.
        """
        root_node = self._get_process_node_id(root_pid)
        if root_node not in self.graph:
            return None

        subgraph_nodes: Set[str] = {root_node}
        ancestors: Set[str] = set()

        # Bounded backward BFS (ancestors)
        q_back = deque([(root_node, 0)])
        while q_back and len(subgraph_nodes) < max_nodes:
            curr, depth = q_back.popleft()
            if depth >= max_depth:
                continue
            for pred in self.graph.predecessors(curr):
                if pred not in subgraph_nodes:
                    subgraph_nodes.add(pred)
                    ancestors.add(pred)
                    q_back.append((pred, depth + 1))

        # Include direct syscall artifacts performed by causal ancestors
        for anc in list(ancestors):
            for succ in self.graph.successors(anc):
                if len(subgraph_nodes) >= max_nodes:
                    break
                subgraph_nodes.add(succ)

        # Bounded forward BFS (descendants)
        q_fwd = deque([(root_node, 0)])
        visited_fwd = {root_node}
        while q_fwd and len(subgraph_nodes) < max_nodes:
            curr, depth = q_fwd.popleft()
            if depth >= max_depth:
                continue
            for succ in self.graph.successors(curr):
                subgraph_nodes.add(succ)
                if succ not in visited_fwd:
                    visited_fwd.add(succ)
                    q_fwd.append((succ, depth + 1))

        return self.graph.subgraph(subgraph_nodes).copy()

    def prune_stale_nodes(self, current_ts_ns: int) -> int:
        """
        Discards nodes inactive beyond the sliding time window and removes orphan
        non-process artifacts. Returns the number of pruned nodes.
        """
        cutoff = current_ts_ns - self.time_window_ns
        stale_nodes = [
            n for n, data in self.graph.nodes(data=True)
            if data.get("last_active_ts", 0) < cutoff
        ]
        if stale_nodes:
            self.graph.remove_nodes_from(stale_nodes)

        # Remove isolated non-process nodes (files/sockets left orphaned after process pruning)
        orphan_artifacts = [
            n for n, data in self.graph.nodes(data=True)
            if data.get("entity_type") != EntityType.PROCESS and self.graph.degree(n) == 0
        ]
        if orphan_artifacts:
            self.graph.remove_nodes_from(orphan_artifacts)

        total_pruned = len(stale_nodes) + len(orphan_artifacts)
        self.stats["nodes_pruned"] += total_pruned

        self.pid_to_node = {
            pid: node for pid, node in self.pid_to_node.items()
            if node in self.graph
        }
        return total_pruned
