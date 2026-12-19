# System Architecture & Dataflow Diagrams — `eBPF-GNN` (`2d77bda`)

## 1. End-to-End 5-Stage Detection, Mitigation & Light Mode SOC Pipeline

```mermaid
flowchart LR
    subgraph Kernel["Linux Host Kernel >= 5.8 (Blocked on Windows 11 Host)"]
        K1["Syscalls: setns, execve, vfs_write, ptrace, clone, socket, mount"]
        K2["probes.bpf.c (CO-RE) -> BPF_MAP_TYPE_RINGBUF (4 MiB)"]
        K1 --> K2
    end

    subgraph Sim["Synthetic Workload & Exploit Generator (Active Demo Mode)"]
        S1["TelemetryGenerator (seedable · synthetic_simulator)"]
    end

    subgraph Userspace["Userspace Telemetry & Provenance Engine"]
        U1["EbpfRingBufferCollector / REST Ingest<br/>(224B ctypes ABI + EventReorderBuffer)"]
        U2["ProvenanceDAG G_t = (V_t, E_t, phi_V, phi_E)<br/>15s Sliding Window + Dedup + Bounded BFS Slice"]
        U1 --> U2
    end

    subgraph GNN["Edge-Conditioned GraphSAGE Engine"]
        G1["graph_to_tensors: phi_V in R^16, phi_E in R^10"]
        G2["3-Layer SAGEConvLayer + Residual Skips<br/>Mean + scatter_reduce(amax) Pooling -> 38,529 Params"]
        G3["Sigmoid Breakout Score -> SECURE / SUSPICIOUS / ESCAPED / MITIGATED"]
        G1 --> G2 --> G3
    end

    subgraph Response["Mitigation & Light Mode SOC Control Plane"]
        R1["MITRE Classifier: T1068, T1611, T1610, T1055"]
        R2["K8sMitigationController<br/>(simulation_dry_run / injected K8s API)"]
        R3["ConcurrentSocHTTPServer & Light Mode SOC UI (#f8fafc)<br/>eBPF-GNN Logo + 6 KPIs + Vis.js/SVG DAG Inspector + Policy Controls"]
        R1 --> R2
        G3 -->|"Score >= 0.70"| R1
        G3 -->|"Rich Graph JSON"| R3
        R2 -->|"JSONL Audit"| R3
    end

    K2 -.->|"Linux live mode"| U1
    S1 -->|"telemetry_source=synthetic_simulator"| U1
```

---

## 2. Provenance DAG Causal Entity & Edge Construction

```mermaid
flowchart TD
    EV["Incoming Ordered SysEvent"] --> CHK{"Duplicate Key Seen?"}
    CHK -- Yes --> DROP["Increment duplicates_skipped & Drop"]
    CHK -- No --> ENT["Create/Update Process Node proc_pid<br/>(uid, gid, cap_effective, mnt_ns_id, is_host_ns)"]
    ENT --> SW{"EventType Dispatch"}
    SW -->|CLONE| C1["Link proc_pid --CLONE--> proc_target (skip self-loop)"]
    SW -->|EXECVE| C2["Link proc_pid --EXECVE--> file_target_path"]
    SW -->|SETNS| C3["Link proc_pid --SETNS_HOST_ESCAPE / SWITCH--> ns_id<br/>Flag is_host_ns if inode == 4026531840"]
    SW -->|VFS_WRITE| C4["Link proc_pid --VFS_WRITE--> file_target_path"]
    SW -->|PTRACE| C5["Link proc_pid --PTRACE_INJECT--> proc_target"]
    SW -->|SOCK_CREATE| C6["Link proc_pid --SOCK_CREATE--> sock_target"]
    SW -->|MOUNT| C7["Link proc_pid --MOUNT--> file_mount_target"]
```

---

## 3. GraphSAGE Edge-Conditioned Message Passing & Scoring Architecture

```mermaid
flowchart TB
    IN["Input Subgraph Tensors: X [N, 16], edge_index [2, E], edge_attr [E, 10], batch [N]"]
    IN --> PROJ["Linear Projection + ReLU: R^16 -> R^64"]
    PROJ --> L1["SAGEConvLayer 1 + Residual Skip + Dropout<br/>(edge_proj: R^10 -> R^64, LayerNorm, ReLU)"]
    L1 --> L2["SAGEConvLayer 2 + Residual Skip + Dropout"]
    L2 --> L3["SAGEConvLayer 3 + Residual Skip + Dropout"]
    L3 --> MP["Vectorized Mean Pooling [B, 64]"]
    L3 --> MX["Vectorized Max Pooling scatter_reduce_(amax) [B, 64]"]
    MP --> CAT["Concatenate [B, 128]"]
    MX --> CAT
    CAT --> MLP["MLP Head: 128 -> 64 -> 32 -> 1"]
    MLP --> SIG["Sigmoid Probability Score in [0.0, 1.0]"]
```

---

## 4. Threat Classification & Autonomous Mitigation Decision Flow

```mermaid
stateDiagram-v2
    [*] --> Evaluated: GNN Breakout Score Computed
    Evaluated --> Secure: score < 0.45 (SECURE · No Quarantine)
    Evaluated --> Suspicious: 0.45 <= score < 0.70 (SUSPICIOUS · Monitor)
    Evaluated --> CheckNS: score >= 0.70
    CheckNS --> BlockedNS: ns in {kube-system, kube-public, kube-node-lease}
    CheckNS --> PolicySelect: Protected Check Passed
    PolicySelect --> AlertOnly: ALERT_ONLY (0.70 <= score < 0.75)
    PolicySelect --> Isolate: QUARANTINE_ISOLATE (0.75 <= score < 0.90)
    PolicySelect --> Evict: QUARANTINE_AND_EVICT (score >= 0.90 or T1611/T1068)
    Isolate --> Mitigated: Apply Pod-Scoped NetworkPolicy + Audit JSONL
    Evict --> Mitigated: Isolate + Evict (GracePeriod=0s) + Audit JSONL
    AlertOnly --> EscapedAlert: Non-destructive Audit JSONL (ESCAPED / ALERT_LOGGED)
    Mitigated --> Rollback: Manual ROLLBACK Removes Label & NetworkPolicy
```

---

## 5. Runtime Security & Hardened Dashboard Boundary Model

```mermaid
flowchart LR
    B["Browser / Client<br/>127.0.0.1 Default<br/>Offline API: UNREACHABLE Guard"] -->|"<= 1 MiB Body (413)<br/>Sliding-Window Rate Limit (429)<br/>Optional Bearer Token (401)"| API["ConcurrentSocHTTPServer<br/>(backlog=128, _drain_request_body)"]
    API -->|"RFC1123 pod/ns (400)<br/>container_id hex regex<br/>Rejects ebpf_kernel spoof"| GNN["BreakoutInferenceEngine<br/>(weights_only=True,<br/>REPO_ROOT checkpoint)"]
    GNN -->|"Rich Node/Edge JSON +<br/>Runtime vs Static Metrics"| UI["Light Mode SOC Console<br/>(Vis.js + SVG Fallback)"]
```
