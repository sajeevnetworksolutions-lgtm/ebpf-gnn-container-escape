# System Architecture & Dataflow Diagrams — `eBPF-GNN`

## 1. End-to-End 5-Stage Detection & Mitigation Pipeline

```mermaid
flowchart LR
    subgraph Kernel["Linux Host Kernel >= 5.8 (Blocked on Windows Host)"]
        K1["Syscalls: setns, execve, vfs_write, ptrace, clone, socket, mount"]
        K2["probes.bpf.c (CO-RE) -> BPF_MAP_TYPE_RINGBUF (4 MiB)"]
        K1 --> K2
    end

    subgraph Sim["Synthetic Workload & Exploit Generator (Active Demo Mode)"]
        S1["TelemetryGenerator (seedable)"]
    end

    subgraph Userspace["Userspace Telemetry & Provenance Engine"]
        U1["EbpfRingBufferCollector / REST Ingest<br/>(224B ctypes ABI + EventReorderBuffer)"]
        U2["ProvenanceDAG G_t = (V_t, E_t, phi_V, phi_E)<br/>15s Sliding Window + Dedup + Bounded BFS Slice"]
        U1 --> U2
    end

    subgraph GNN["Edge-Conditioned GraphSAGE Engine"]
        G1["graph_to_tensors: phi_V in R^16, phi_E in R^10"]
        G2["3-Layer SAGEConvLayer + Residual Skips<br/>Mean + scatter_reduce(amax) Pooling -> 38,529 Params"]
        G3["Sigmoid Breakout Score vs Threshold (0.70)"]
        G1 --> G2 --> G3
    end

    subgraph Response["Mitigation & SOC Control Plane"]
        R1["MITRE Classifier: T1068, T1611, T1610, T1055"]
        R2["K8sMitigationController<br/>(simulation_dry_run / injected K8s API)"]
        R3["ConcurrentSocHTTPServer & Light Mode SOC UI"]
        R1 --> R2
        G3 -->|"Score >= 0.70"| R1
        G3 -->|"REST / Vis.js"| R3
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

## 4. Autonomous Mitigation & Protected Namespace Decision Flow

```mermaid
stateDiagram-v2
    [*] --> Evaluated: GNN Breakout Score Computed
    Evaluated --> Benign: score < 0.70 (No Quarantine)
    Evaluated --> CheckNS: score >= 0.70
    CheckNS --> BlockedNS: ns in {kube-system, kube-public, kube-node-lease}
    CheckNS --> PolicySelect: Protected Check Passed
    PolicySelect --> AlertOnly: ALERT_ONLY (0.70 <= score < 0.75)
    PolicySelect --> Isolate: QUARANTINE_ISOLATE (0.75 <= score < 0.90)
    PolicySelect --> Evict: QUARANTINE_AND_EVICT (score >= 0.90 or T1611/T1068)
    Isolate --> Audit: Apply Pod-Scoped NetworkPolicy Label + Audit JSONL
    Evict --> Audit: Isolate + Evict (GracePeriod=0s) + Audit JSONL
    AlertOnly --> Audit: Non-destructive Audit JSONL
    Audit --> Rollback: Manual Rollback Removes Pod Label & NetworkPolicy
```

---

## 5. Runtime Security & Deployment Boundary Model

```mermaid
flowchart LR
    B["Browser / Client<br/>127.0.0.1 Only Default"] -->|"<= 1 MiB Body<br/>Sliding-Window Rate Limit (429)<br/>Optional Bearer Token (401)"| API["ConcurrentSocHTTPServer<br/>(backlog=128, _drain_request_body)"]
    API -->|"Validates RFC1123 pod/ns<br/>Validates container_id hex<br/>Rejects ebpf_kernel spoof"| GNN["BreakoutInferenceEngine<br/>(weights_only=True,<br/>REPO_ROOT checkpoint)"]
    GNN -->|"If score >= 0.70"| K8S["K8sMitigationController<br/>(Protected NS Guard,<br/>Bounded Retry, Audit JSONL)"]
```
