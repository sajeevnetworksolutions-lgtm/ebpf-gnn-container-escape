"""
eBPF-GNN: Empirical Validation & Benchmarking Suite
Evaluates:
- 5 Zero-Day / Container Escape Attack Vectors (100 trials each = 500 attack trials)
- 3 Benign Production Workloads (100 trials each = 300 benign trials)
- Full Confusion Matrix (TP, FP, TN, FN), Precision, Recall, F1, FAR
- Mean, P50, P95, P99 Inference Latency, Throughput, and Memory Usage
- End-to-End Mitigation Execution Latency
- Leave-One-Attack-Out (LOAO) Zero-Day Generalization Protocol
"""

import json
import os
import time
import tracemalloc
from typing import Any, Dict, List
import numpy as np
import psutil
import tabulate
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

from daemon.k8s_mitigation import K8sMitigationController
from daemon.provenance_dag import ProvenanceDAG
from daemon.telemetry_generator import TelemetryGenerator
from gnn_engine.inference import BreakoutInferenceEngine, DEFAULT_CHECKPOINT_PATH
from gnn_engine.train import evaluate_leave_one_attack_out


def run_comprehensive_benchmark(
    checkpoint_path: str = DEFAULT_CHECKPOINT_PATH,
    num_trials: int = 100,
    seed: int = 2026,
    run_loao: bool = True,
    report_path: str = "logs/benchmark_report.json",
) -> Dict[str, Any]:
    print("=" * 80)
    print("[+] EMPIRICAL BENCHMARKING SUITE: eBPF-GNN")
    print("=" * 80)

    engine = BreakoutInferenceEngine(checkpoint_path=checkpoint_path)
    generator = TelemetryGenerator(seed=seed)
    mitigator = K8sMitigationController(
        dry_run=True,
        audit_log_path="logs/benchmark_mitigation_audit.jsonl",
        verbose=False,
    )

    process = psutil.Process(os.getpid())
    mem_before_mb = process.memory_info().rss / (1024 * 1024)

    # Warmup PyTorch CPU allocator/JIT paths (excluded from steady-state streaming latency)
    _w_dag = ProvenanceDAG()
    _w_evs = generator.generate_nginx_workload(num_requests=3)
    for _e in _w_evs:
        _w_dag.add_event(_e)
    _ = engine.predict_subgraph(_w_dag.extract_causal_subgraph(_w_evs[-1].pid))

    exploit_tests = [
        ("Dirty Pipe (CVE-2022-0847)", generator.generate_dirty_pipe_exploit, "vulnerable-web-pod"),
        ("runc Breakout (CVE-2024-21626)", generator.generate_runc_breakout_exploit, "attacker-job-pod"),
        ("CAP_SYS_ADMIN release_agent", generator.generate_cap_sys_admin_release_agent_exploit, "privileged-agent-pod"),
        ("Docker Daemon Socket Abuse", generator.generate_docker_sock_exploit, "monitoring-pod"),
        ("Process Injection (ptrace T1055)", generator.generate_ptrace_injection_exploit, "debug-pod"),
    ]

    benign_tests = [
        ("Nginx High-Concurrency Web Traffic", generator.generate_nginx_workload),
        ("Redis High-Throughput In-Memory Caching", generator.generate_redis_workload),
        ("CI/CD Build & Compilation Workflows", generator.generate_cron_build_workload),
    ]

    y_true: List[int] = []
    y_pred: List[int] = []
    all_latencies: List[float] = []
    mitigation_latencies: List[float] = []
    exploit_rows = []
    benign_rows = []

    wall_start = time.perf_counter()

    # 1. Attack Vector Trials
    print(f"\n[*] Evaluating Attack Detection ({num_trials} trials x {len(exploit_tests)} vectors = {num_trials * len(exploit_tests)} attack trials)...")
    for name, gen_fn, pod_name in exploit_tests:
        detected_count = 0
        scores = []
        vec_latencies = []
        for _ in range(num_trials):
            dag = ProvenanceDAG()
            events = gen_fn()
            for e in events:
                dag.add_event(e)
            subgraph = dag.extract_causal_subgraph(events[-1].pid)
            res = engine.predict_subgraph(subgraph)

            pred = 1 if res["is_anomalous"] else 0
            y_true.append(1)
            y_pred.append(pred)
            detected_count += pred
            scores.append(res["breakout_score"])
            all_latencies.append(res["latency_ms"])
            vec_latencies.append(res["latency_ms"])

            if pred == 1:
                m_res = mitigator.execute_mitigation(
                    pod_name=pod_name,
                    namespace="production",
                    subgraph=subgraph,
                    breakout_score=res["breakout_score"],
                )
                mitigation_latencies.append(m_res["mitigation_latency_ms"])

        det_rate = (detected_count / num_trials) * 100.0
        exploit_rows.append([
            name,
            num_trials,
            detected_count,
            num_trials - detected_count,
            f"{det_rate:.2f}%",
            f"{np.mean(scores) * 100:.2f}%",
            f"{np.mean(vec_latencies):.3f} ms",
        ])

    print(tabulate.tabulate(
        exploit_rows,
        headers=["Exploit Vector", "Trials", "TP", "FN", "Detection Rate", "Avg Score", "Mean Latency"],
        tablefmt="github",
    ))

    # 2. Benign Stress Workload Trials
    print(f"\n[*] Evaluating Benign Stress Workloads ({num_trials} trials x {len(benign_tests)} workloads = {num_trials * len(benign_tests)} benign trials)...")
    for name, gen_fn in benign_tests:
        fp_count = 0
        scores = []
        vec_latencies = []
        for _ in range(num_trials):
            dag = ProvenanceDAG()
            events = gen_fn()
            for e in events:
                dag.add_event(e)
            subgraph = dag.extract_causal_subgraph(events[-1].pid)
            res = engine.predict_subgraph(subgraph)

            pred = 1 if res["is_anomalous"] else 0
            y_true.append(0)
            y_pred.append(pred)
            fp_count += pred
            scores.append(res["breakout_score"])
            all_latencies.append(res["latency_ms"])
            vec_latencies.append(res["latency_ms"])

        far = (fp_count / num_trials) * 100.0
        benign_rows.append([
            name,
            num_trials,
            num_trials - fp_count,
            fp_count,
            f"{far:.2f}%",
            f"{np.mean(scores) * 100:.2f}%",
            f"{np.mean(vec_latencies):.3f} ms",
        ])

    print(tabulate.tabulate(
        benign_rows,
        headers=["Benign Workload", "Trials", "TN", "FP", "FAR (%)", "Avg Score", "Mean Latency"],
        tablefmt="github",
    ))

    wall_elapsed_s = time.perf_counter() - wall_start
    mem_after_mb = process.memory_info().rss / (1024 * 1024)

    # Measure peak Python allocation separately so tracemalloc hooks do not skew latency
    tracemalloc.start()
    _m_dag = ProvenanceDAG()
    _m_evs = generator.generate_dirty_pipe_exploit()
    for _e in _m_evs:
        _m_dag.add_event(_e)
    _ = engine.predict_subgraph(_m_dag.extract_causal_subgraph(_m_evs[-1].pid))
    _, peak_traced_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # 3. Aggregate Classification & Latency Metrics
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])
    total_trials = len(y_true)
    precision = float(precision_score(y_true, y_pred, zero_division=0))
    recall = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))
    far_overall = fp / max(fp + tn, 1)

    mean_lat = float(np.mean(all_latencies))
    p50_lat = float(np.percentile(all_latencies, 50))
    p95_lat = float(np.percentile(all_latencies, 95))
    p99_lat = float(np.percentile(all_latencies, 99))
    throughput_gps = total_trials / max(sum(all_latencies) / 1000.0, 1e-6)
    e2e_throughput_gps = total_trials / max(wall_elapsed_s, 1e-6)

    mean_mit_lat = float(np.mean(mitigation_latencies)) if mitigation_latencies else 0.0
    p95_mit_lat = float(np.percentile(mitigation_latencies, 95)) if mitigation_latencies else 0.0

    print("\n" + "-" * 72)
    print(f"[METRICS] AGGREGATE RESULTS ACROSS {total_trials} TRIALS ({tp + fn} attack, {tn + fp} benign)")
    print(f"   * Confusion Matrix      : TP={tp}, FP={fp}, TN={tn}, FN={fn}")
    print(f"   * Detection Rate (Rec)  : {recall * 100:.2f}%")
    print(f"   * Precision             : {precision * 100:.2f}%")
    print(f"   * F1 Score              : {f1:.4f}")
    print(f"   * False Alarm Rate (FAR): {far_overall * 100:.2f}%")
    print(f"   * Inference Latency     : Mean={mean_lat:.3f}ms | P50={p50_lat:.3f}ms | P95={p95_lat:.3f}ms | P99={p99_lat:.3f}ms")
    print(f"   * Inference Throughput  : {throughput_gps:.1f} subgraphs/sec (E2E incl. DAG+Mitigation: {e2e_throughput_gps:.1f}/sec)")
    print(f"   * Mitigation Latency    : Mean={mean_lat + mean_mit_lat:.3f}ms total | Mitigation step Mean={mean_mit_lat:.3f}ms (P95={p95_mit_lat:.3f}ms) [mode={mitigator.execution_mode}]")
    print(f"   * Memory Profile        : RSS={mem_after_mb:.1f} MB (Delta={mem_after_mb - mem_before_mb:+.2f} MB) | Tracemalloc Peak={peak_traced_bytes / (1024*1024):.2f} MB")
    print("-" * 72)

    loao_summary = {}
    if run_loao:
        print("\n[*] Running Leave-One-Attack-Out (LOAO) True Zero-Day Generalization Protocol...")
        loao_res = evaluate_leave_one_attack_out(epochs=20, threshold=engine.threshold, seed=seed)
        loao_rows = []
        for fam, m in loao_res.items():
            loao_summary[fam] = m
            loao_rows.append([
                fam,
                f"{m['recall']*100:.2f}%",
                f"{m['precision']*100:.2f}%",
                f"{m['far']*100:.2f}%",
                f"{m['f1']:.4f}",
            ])
        print(tabulate.tabulate(
            loao_rows,
            headers=["Held-Out Unseen Attack Family", "Zero-Day Recall", "Precision", "Benign FAR", "F1"],
            tablefmt="github",
        ))

    report = {
        "seed": seed,
        "checkpoint": checkpoint_path,
        "threshold": engine.threshold,
        "trial_accounting": {
            "trials_per_vector": num_trials,
            "attack_vectors": len(exploit_tests),
            "benign_workloads": len(benign_tests),
            "attack_trials": num_trials * len(exploit_tests),
            "benign_trials": num_trials * len(benign_tests),
            "total_trials": total_trials,
        },
        "classification": {
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "detection_rate": recall,
            "precision": precision,
            "f1": f1,
            "far": far_overall,
        },
        "latency_ms": {
            "mean": mean_lat,
            "p50": p50_lat,
            "p95": p95_lat,
            "p99": p99_lat,
            "mitigation_mean": mean_mit_lat,
            "mitigation_p95": p95_mit_lat,
        },
        "throughput_subgraphs_per_sec": throughput_gps,
        "e2e_throughput_per_sec": e2e_throughput_gps,
        "memory": {
            "rss_mb": mem_after_mb,
            "tracemalloc_peak_mb": peak_traced_bytes / (1024 * 1024),
        },
        "mitigation_execution_mode": mitigator.execution_mode,
        "loao_zero_day": loao_summary,
    }

    os.makedirs(os.path.dirname(report_path) or ".", exist_ok=True)
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\n[+] Full benchmark JSON report saved to '{report_path}'")
    return report


if __name__ == "__main__":
    run_comprehensive_benchmark()
