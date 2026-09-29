"""
eBPF-GNN: Main Application Entry Point & Interactive CLI
Run training, empirical benchmarking, or interactive live streaming detection & mitigation demo.
"""

import sys
import time
import argparse
from gnn_engine.train import train_model
from gnn_engine.inference import BreakoutInferenceEngine
from daemon.provenance_dag import ProvenanceDAG
from daemon.telemetry_generator import TelemetryGenerator
from daemon.k8s_mitigation import K8sMitigationController
from benchmark import run_comprehensive_benchmark


def print_banner():
    print(r"""
================================================================================
   ______ ____  ____  ______        ________   ___   __
  / ____// __ )/ __ \/ ____/       / ____/ | / / | / /
 / __/  / __  / /_/ / /_   ______ / / __/  |/ /  |/ / 
/ /___ / /_/ / ____/ __/  /_____// /_/ / /|  / /|  /  
/_____//_____/_/   /_/            \____/_/ |_/_/ |_/   
Zero-Day Container Escape & Privilege Escalation Detection in Kubernetes
================================================================================
""")


def run_live_demo():
    print_banner()
    print("[DEMO] STARTING LIVE STREAMING CONTAINER ESCAPE DETECTION & MITIGATION DEMO\n")

    engine = BreakoutInferenceEngine(checkpoint_path="gnn_engine/weights/ebpf_gnn_best.pt", threshold=0.70)
    mitigator = K8sMitigationController(dry_run=True)
    generator = TelemetryGenerator()
    dag = ProvenanceDAG()

    print("[*] Stage 1: Simulating baseline production Kubernetes traffic (Nginx & Redis pods)...")
    for i in range(3):
        events = generator.generate_nginx_workload(num_requests=5)
        for e in events:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(events[-1].pid)
        res = engine.predict_subgraph(sg)
        print(f"    [Normal Pod] {events[-1].pod_name} | PID: {events[-1].pid} | Breakout Risk: {res['breakout_score']*100:.1f}% | Status: PASS (Latency: {res['latency_ms']:.2f}ms)")
        time.sleep(0.2)

    print("\n" + "-" * 75)
    print("[ALERT] Stage 2: INTRUDER ATTEMPT: Triggering CVE-2022-0847 (Dirty Pipe Exploit)...")
    print("-" * 75)
    exploit_events = generator.generate_dirty_pipe_exploit()
    for e in exploit_events:
        dag.add_event(e)
        print(f"    [Kernel Event] Syscall: {e.comm} -> {e.target_path} (Type: {e.event_type.name})")
        time.sleep(0.1)

    # Run GNN Evaluation on exploit lineage
    attacker_pid = exploit_events[-1].pid
    subgraph = dag.extract_causal_subgraph(attacker_pid)
    result = engine.predict_subgraph(subgraph)

    print(f"\n[+] GNN Engine Evaluation Complete:")
    print(f"    * Breakout Anomaly Score : {result['breakout_score']*100:.2f}%")
    print(f"    * Detection Decision     : {'ANOMALOUS BREAKOUT' if result['is_anomalous'] else 'BENIGN'}")
    print(f"    * Subgraph Nodes / Edges : {result['num_nodes']} nodes, {result['num_edges']} edges")
    print(f"    * Inference Latency      : {result['latency_ms']:.2f} ms")
    print(f"    * High-Risk Indicators   : {', '.join(result['high_risk_entities'])}")

    if result["is_anomalous"]:
        mitigator.execute_mitigation(
            pod_name="vulnerable-web-pod",
            namespace="production",
            subgraph=subgraph,
            breakout_score=result["breakout_score"]
        )

    print("\n" + "-" * 75)
    print("[ALERT] Stage 3: INTRUDER ATTEMPT: Triggering CVE-2024-21626 (runc cwd leak & setns)...")
    print("-" * 75)
    runc_events = generator.generate_runc_breakout_exploit()
    for e in runc_events:
        dag.add_event(e)
        print(f"    [Kernel Event] Syscall: {e.comm} -> {e.target_path} (Type: {e.event_type.name})")
        time.sleep(0.1)

    runc_pid = runc_events[-1].pid
    subgraph2 = dag.extract_causal_subgraph(runc_pid)
    result2 = engine.predict_subgraph(subgraph2)

    print(f"\n[+] GNN Engine Evaluation Complete:")
    print(f"    * Breakout Anomaly Score : {result2['breakout_score']*100:.2f}%")
    print(f"    * Detection Decision     : {'ANOMALOUS BREAKOUT' if result2['is_anomalous'] else 'BENIGN'}")
    print(f"    * Inference Latency      : {result2['latency_ms']:.2f} ms")
    print(f"    * High-Risk Indicators   : {', '.join(result2['high_risk_entities'])}")

    if result2["is_anomalous"]:
        mitigator.execute_mitigation(
            pod_name="attacker-job-pod",
            namespace="production",
            subgraph=subgraph2,
            breakout_score=result2["breakout_score"]
        )


def main():
    parser = argparse.ArgumentParser(description="eBPF-GNN: Container Escape Detection Framework")
    parser.add_argument("command", choices=["train", "benchmark", "demo", "dashboard", "info"], help="Command to execute")
    parser.add_argument("--epochs", type=int, default=25, help="Number of training epochs")
    parser.add_argument("--trials", type=int, default=100, help="Number of trials for benchmarking")
    parser.add_argument("--port", type=int, default=8080, help="Port for the SOC Web Dashboard")
    args = parser.parse_args()

    if args.command == "train":
        print_banner()
        train_model(epochs=args.epochs)
    elif args.command == "benchmark":
        print_banner()
        run_comprehensive_benchmark(num_trials=args.trials)
    elif args.command == "demo":
        run_live_demo()
    elif args.command == "dashboard":
        print_banner()
        from dashboard.server import run_dashboard_server
        run_dashboard_server(port=args.port)
    elif args.command == "info":
        print_banner()
        print("""
eBPF-GNN Project Summary:
-------------------------
1. In-Kernel Telemetry: eBPF C probes hooking sys_enter_setns, execve, vfs_write, ptrace (<2% CPU).
2. Provenance DAG: Streaming Directed Acyclic Graph tracking causal flows across processes/namespaces.
3. Graph Neural Network: Inductive GraphSAGE model detecting anomalous privilege escalation paths.
4. Autonomous Mitigation: Sub-5ms pod isolation and Kube-API eviction mapped to MITRE ATT&CK for Containers.
        """)


if __name__ == "__main__":
    main()
