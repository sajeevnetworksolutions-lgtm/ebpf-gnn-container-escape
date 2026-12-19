"""
eBPF-GNN: Main Application Entry Point & Interactive CLI
Supports:
- train:     Train the Edge-Conditioned GraphSAGE model
- benchmark: Run full empirical benchmarks + Leave-One-Attack-Out zero-day evaluation
- demo:      Run streaming synthetic container escape detection & mitigation demo
- collect:   Attach live Linux eBPF probes (requires Linux >=5.8 with BTF & CAP_BPF/root)
- dashboard: Launch the Light Mode Web SOC Server & REST API
- info:      Display architecture & baseline overview
"""

import argparse
import getpass
import os
import sys
import time
from benchmark import run_comprehensive_benchmark
from daemon.ebpf_collector import EbpfRingBufferCollector, check_ebpf_environment
from daemon.k8s_mitigation import K8sMitigationController
from daemon.provenance_dag import ProvenanceDAG
from daemon.telemetry_generator import TelemetryGenerator
from gnn_engine.inference import BreakoutInferenceEngine, DEFAULT_CHECKPOINT_PATH
from gnn_engine.train import train_model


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
    print("[DEMO] STARTING STREAMING SYNTHETIC DETECTION & MITIGATION DEMO\n")

    engine = BreakoutInferenceEngine(checkpoint_path=DEFAULT_CHECKPOINT_PATH)
    mitigator = K8sMitigationController(dry_run=True)
    generator = TelemetryGenerator(seed=42)
    dag = ProvenanceDAG()

    print("[*] Stage 1: Simulating baseline production Kubernetes traffic (Nginx & Redis pods)...")
    for _ in range(3):
        events = generator.generate_nginx_workload(num_requests=5)
        for e in events:
            dag.add_event(e)
        sg = dag.extract_causal_subgraph(events[-1].pid)
        res = engine.predict_subgraph(sg)
        print(
            f"    [Normal Pod] {events[-1].pod_name} | PID: {events[-1].pid} | "
            f"Breakout Risk: {res['breakout_score']*100:.1f}% | Status: PASS (Latency: {res['latency_ms']:.2f}ms)"
        )
        time.sleep(0.1)

    for stage_idx, (label, gen_fn, pod_name) in enumerate([
        ("CVE-2022-0847 (Dirty Pipe Exploit)", generator.generate_dirty_pipe_exploit, "vulnerable-web-pod"),
        ("CVE-2024-21626 (runc cwd leak & setns)", generator.generate_runc_breakout_exploit, "attacker-job-pod"),
    ], start=2):
        print("\n" + "-" * 75)
        print(f"[ALERT] Stage {stage_idx}: INTRUDER ATTEMPT: Triggering {label}...")
        print("-" * 75)
        evs = gen_fn()
        for e in evs:
            dag.add_event(e)
            print(f"    [Kernel Event] Syscall: {e.comm} -> {e.target_path} (Type: {e.event_type.name})")
        sg = dag.extract_causal_subgraph(evs[-1].pid)
        res = engine.predict_subgraph(sg)
        print("\n[+] GNN Engine Evaluation Complete:")
        print(f"    * Breakout Anomaly Score : {res['breakout_score']*100:.2f}%")
        print(f"    * Detection Decision     : {'ANOMALOUS BREAKOUT' if res['is_anomalous'] else 'BENIGN'}")
        print(f"    * Subgraph Nodes / Edges : {res['num_nodes']} nodes, {res['num_edges']} edges")
        print(f"    * Inference Latency      : {res['latency_ms']:.2f} ms")
        print(f"    * High-Risk Indicators   : {', '.join(res['high_risk_entities'])}")
        if res["is_anomalous"]:
            mitigator.execute_mitigation(
                pod_name=pod_name,
                namespace="production",
                subgraph=sg,
                breakout_score=res["breakout_score"],
            )


def run_live_ebpf_collector():
    print_banner()
    env = check_ebpf_environment()
    print(f"[*] Kernel eBPF Environment Check: {env}")
    if not env["supported"]:
        print("[!] Live kernel capture unavailable on this host:")
        for r in env["reasons"]:
            print(f"    - {r}")
        return

    engine = BreakoutInferenceEngine(checkpoint_path=DEFAULT_CHECKPOINT_PATH)
    mitigator = K8sMitigationController(dry_run=False)
    dag = ProvenanceDAG()
    collector = EbpfRingBufferCollector()

    def _handle_event(ev):
        dag.add_event(ev)
        sg = dag.extract_causal_subgraph(ev.pid)
        res = engine.predict_subgraph(sg)
        if res["is_anomalous"]:
            mitigator.execute_mitigation(
                pod_name=ev.pod_name or f"container-{ev.container_id or ev.pid}",
                namespace="default",
                subgraph=sg,
                breakout_score=res["breakout_score"],
            )

    print("[+] Attaching eBPF probes and polling ring buffer (Ctrl+C to stop)...")
    collector.start(_handle_event)
    try:
        while True:
            time.sleep(1.0)
            dag.prune_stale_nodes(time.time_ns())
    except KeyboardInterrupt:
        print("\n[*] Stopping live eBPF collector...")
        collector.stop()
        print(f"[*] Collector stats: {collector.stats}")


def main():
    parser = argparse.ArgumentParser(description="eBPF-GNN: Container Escape Detection Framework")
    parser.add_argument(
        "command",
        choices=["train", "benchmark", "demo", "collect", "dashboard", "init-admin", "info"],
        help="Command to execute",
    )
    parser.add_argument("--epochs", type=int, default=30, help="Number of training epochs")
    parser.add_argument("--trials", type=int, default=100, help="Number of trials per vector for benchmarking")
    parser.add_argument("--seed", type=int, default=2026, help="Random seed for reproducibility")
    parser.add_argument("--no-loao", action="store_true", help="Skip Leave-One-Attack-Out zero-day evaluation")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Host address for the SOC Web Dashboard")
    parser.add_argument("--port", type=int, default=8080, help="Port for the SOC Web Dashboard")
    parser.add_argument("--username", type=str, default="", help="Initial Super Administrator username (for init-admin)")
    parser.add_argument("--email", type=str, default="", help="Initial Super Administrator email (for init-admin)")
    parser.add_argument("--full-name", type=str, default="Platform Super Administrator", help="Full name (for init-admin)")
    args = parser.parse_args()

    if args.command == "train":
        print_banner()
        train_model(epochs=args.epochs, seed=args.seed)
    elif args.command == "benchmark":
        print_banner()
        run_comprehensive_benchmark(num_trials=args.trials, seed=args.seed, run_loao=not args.no_loao)
    elif args.command == "demo":
        run_live_demo()
    elif args.command == "collect":
        run_live_ebpf_collector()
    elif args.command == "dashboard":
        print_banner()
        from dashboard.server import run_dashboard_server
        run_dashboard_server(host=args.host, port=args.port)
    elif args.command == "init-admin":
        from dashboard.auth import AuthError, AuthManager
        auth = AuthManager()
        if not auth.needs_initial_setup():
            print("[!] An administrator account already exists. Use the SOC dashboard User & Access Management view.")
            sys.exit(1)
        username = args.username.strip() or input("Super Admin Username: ").strip()
        email = args.email.strip() or input("Super Admin Email: ").strip()
        pw = os.environ.get("EBPF_GNN_ADMIN_PASSWORD") or getpass.getpass("Super Admin Password (min 12 chars, 3 classes): ")
        if not os.environ.get("EBPF_GNN_ADMIN_PASSWORD"):
            pw_confirm = getpass.getpass("Confirm Password: ")
            if pw != pw_confirm:
                print("[!] Passwords do not match.")
                sys.exit(1)
        try:
            user = auth.bootstrap_initial_admin(username=username, email=email, password=pw, full_name=args.full_name, ip_address="cli-init")
            print(f"[+] Created Super Administrator '{user['username']}' ({user['email']}).")
        except AuthError as exc:
            print(f"[!] Setup failed: {exc.message}")
            sys.exit(1)
    elif args.command == "info":
        print_banner()
        print(
            "eBPF-GNN Architecture:\n"
            "1. In-Kernel Telemetry : eBPF C probes (setns, execve, vfs_write, ptrace, socket, clone, mount)\n"
            "2. Provenance DAG      : Streaming causal graph G_t = (V_t, E_t, phi_V, phi_E)\n"
            "3. Graph Neural Net    : Edge-conditioned inductive GraphSAGE anomaly detector\n"
            "4. Mitigation & SOC    : MITRE ATT&CK mapping + K8s containment + Light Mode SOC Dashboard"
        )


if __name__ == "__main__":
    main()
