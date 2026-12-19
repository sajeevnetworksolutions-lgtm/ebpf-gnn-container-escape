"""
eBPF-GNN v3 Reproducible Scientific Evaluation, Baseline Comparison, Ablation, & LOAO Harness
===============================================================================================
Preserves v1 ebpf_gnn_best.pt and data/provenance_corpus.json intact.
Evaluates the v3 Causal Bidirectional GraphSAGE architecture across multiple random seeds against:
  - Invariant rules (UID=0, Host-NS, Capabilities, Combined Rule)
  - Untouched v1 ebpf_gnn_best.pt checkpoint
  - Pooled tabular baselines (Random Forest, XGBoost, Graph-Level MLP)
  - 9 Graph Contribution Ablation modes (including fixed independent-seed random topology)
  - Controlled Causal Isomorphism (with and without causal boundary edge flags)
  - Held-Out Unseen Workload Families
  - 6-Family Leave-One-Attack-Out (LOAO) Generalization
"""

import copy
import json
import os
import random
import sys
import time
from collections import defaultdict
from typing import Any, Callable, Dict, List, Tuple

import networkx as nx
import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from xgboost import XGBClassifier

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from daemon.challenge_corpus import (
    CORPUS_V3_METADATA,
    HOST_NS_ID,
    V3_ATTACK_FAMILIES,
    build_and_export_v3_corpus,
    build_causal_sample,
)
from daemon.events import EventType, SysEvent
from gnn_engine.causal_model import (
    CAUSAL_EDGE_FEAT_DIM,
    CAUSAL_NODE_FEAT_DIM,
    CausalGraphSAGEModel,
    apply_causal_ablation,
    causal_graph_to_tensors,
    compute_causal_graph_signature,
)
from gnn_engine.dataset import EDGE_FEAT_DIM, NODE_FEAT_DIM, collate_graph_batch
from gnn_engine.model import GraphSAGEAnomalyDetector

EVAL_SEEDS = [42, 101, 202, 303, 404]


def set_all_seeds(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


def extract_pooled_summary(g: Dict[str, Any], node_dim: int = CAUSAL_NODE_FEAT_DIM, edge_dim: int = CAUSAL_EDGE_FEAT_DIM) -> np.ndarray:
    """Computes [mean(X), max(X), mean(E), max(E)] graph-level summary vector (60-dim)."""
    x = g["x"].numpy()
    e = g["edge_attr"].numpy()
    xm = x.mean(axis=0) if len(x) else np.zeros(node_dim, dtype=np.float32)
    xx = x.max(axis=0) if len(x) else np.zeros(node_dim, dtype=np.float32)
    em = e.mean(axis=0) if len(e) else np.zeros(edge_dim, dtype=np.float32)
    ex = e.max(axis=0) if len(e) else np.zeros(edge_dim, dtype=np.float32)
    return np.concatenate([xm, xx, em, ex]).astype(np.float32)


def compute_binary_metrics(y_true: np.ndarray, probs: np.ndarray, threshold: float) -> Dict[str, Any]:
    preds = (probs >= threshold).astype(int)
    cm = confusion_matrix(y_true, preds, labels=[0, 1])
    tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])
    has_both = len(np.unique(y_true)) > 1
    roc = float(roc_auc_score(y_true, probs)) if has_both else None
    pr = float(average_precision_score(y_true, probs)) if has_both else None
    return {
        "threshold": round(float(threshold), 4),
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, preds, zero_division=0)), 4),
        "fpr": round(float(fp / max(fp + tn, 1)), 4),
        "roc_auc": round(roc, 4) if roc is not None else None,
        "pr_auc": round(pr, 4) if pr is not None else None,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def tune_threshold_val_only(y_val: np.ndarray, val_probs: np.ndarray) -> float:
    """
    Selects decision threshold strictly from validation predictions.
    Breaks exact F1 ties by picking the candidate threshold closest to 0.50 on the plateau.
    """
    candidates = np.linspace(0.25, 0.80, 23)
    scored = [(float(th), float(f1_score(y_val, (val_probs >= th).astype(int), zero_division=0))) for th in candidates]
    best_f1 = max(s[1] for s in scored)
    plateau = [th for th, f1 in scored if f1 >= best_f1 - 1e-4]
    return min(plateau, key=lambda t: abs(t - 0.50))


def aggregate_seed_runs(runs: List[Dict[str, Any]]) -> Dict[str, Any]:
    keys = ["precision", "recall", "f1", "fpr", "roc_auc", "pr_auc", "threshold"]
    agg: Dict[str, Any] = {"n_seeds": len(runs)}
    for k in keys:
        vals = [r[k] for r in runs if r.get(k) is not None]
        if vals:
            agg[k] = {
                "mean": round(float(np.mean(vals)), 4),
                "std": round(float(np.std(vals)), 4),
            }
        else:
            agg[k] = None
    agg["total_cm_across_seeds"] = {
        "tp": int(sum(r["tp"] for r in runs)),
        "fp": int(sum(r["fp"] for r in runs)),
        "tn": int(sum(r["tn"] for r in runs)),
        "fn": int(sum(r["fn"] for r in runs)),
    }
    agg["per_seed"] = runs
    return agg


class GraphLevelMLP(nn.Module):
    def __init__(self, in_dim: int = 60):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(in_dim, 64),
            nn.SiLU(),
            nn.Dropout(0.1),
            nn.Linear(64, 32),
            nn.SiLU(),
            nn.Linear(32, 1),
        )

    def forward_logits(self, x_pool: torch.Tensor) -> torch.Tensor:
        return self.net(x_pool)


def collate_causal_batch(
    graphs: List[Dict[str, Any]],
    edge_dim: int = CAUSAL_EDGE_FEAT_DIM,
) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor]:
    """Collates causal graphs cleanly into disjoint PyTorch batch tensors."""
    total_x, total_ei, total_ea, batch_idx, labels = [], [], [], [], []
    offset = 0
    g_idx = 0
    for g in graphs:
        n = g["num_nodes"]
        if n == 0:
            continue
        total_x.append(g["x"])
        total_ei.append(g["edge_index"] + offset)
        total_ea.append(g["edge_attr"])
        batch_idx.append(torch.full((n,), g_idx, dtype=torch.long))
        labels.append(g["y"])
        offset += n
        g_idx += 1
    if not total_x:
        return (
            torch.zeros((0, CAUSAL_NODE_FEAT_DIM), dtype=torch.float32),
            torch.zeros((2, 0), dtype=torch.long),
            torch.zeros((0, edge_dim), dtype=torch.float32),
            torch.zeros((0,), dtype=torch.long),
            torch.zeros((0, 1), dtype=torch.float32),
        )
    return (
        torch.cat(total_x, dim=0),
        torch.cat(total_ei, dim=1),
        torch.cat(total_ea, dim=0),
        torch.cat(batch_idx, dim=0),
        torch.cat(labels, dim=0).unsqueeze(1),
    )


def train_and_eval_causal_gnn(
    train_gs: List[Dict[str, Any]],
    val_gs: List[Dict[str, Any]],
    test_gs: List[Dict[str, Any]],
    mode: str = "full_bidirectional",
    bidirectional: bool = True,
    epochs: int = 30,
    seed: int = 42,
    save_ckpt_path: str = "",
) -> Tuple[Dict[str, Any], np.ndarray]:
    set_all_seeds(seed)
    tr = [apply_causal_ablation(g, mode, seed=seed, graph_idx=i) for i, g in enumerate(train_gs)]
    va = [apply_causal_ablation(g, mode, seed=seed + 1000, graph_idx=i) for i, g in enumerate(val_gs)]
    te = [apply_causal_ablation(g, mode, seed=seed + 2000, graph_idx=i) for i, g in enumerate(test_gs)]

    edge_dim = tr[0]["edge_attr"].size(1) if tr and tr[0]["edge_attr"].numel() > 0 else CAUSAL_EDGE_FEAT_DIM
    model = CausalGraphSAGEModel(
        node_in_dim=CAUSAL_NODE_FEAT_DIM,
        edge_in_dim=edge_dim,
        hidden_dim=64,
        num_layers=3,
        bidirectional=bidirectional,
        dropout=0.1,
    )
    n_pos = sum(int(g["y"].item()) for g in tr)
    n_neg = len(tr) - n_pos
    pos_w = torch.tensor([max(0.5, min(4.0, n_neg / max(n_pos, 1)))])
    criterion = nn.BCEWithLogitsLoss(pos_weight=pos_w)
    opt = optim.AdamW(model.parameters(), lr=0.0025, weight_decay=1e-4)
    sched = optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)
    rng = random.Random(seed)

    def predict(gs: List[Dict[str, Any]]) -> np.ndarray:
        model.eval()
        out = []
        with torch.no_grad():
            for i in range(0, len(gs), 64):
                b = gs[i:i + 64]
                x, ei, ea, bv, _ = collate_causal_batch(b, edge_dim=edge_dim)
                out.extend(model(x, ei, bv, edge_attr=ea, num_graphs=len(b)).numpy().flatten().tolist())
        return np.array(out, dtype=np.float32)

    vy = np.array([int(g["y"].item()) for g in va])
    ty = np.array([int(g["y"].item()) for g in te])
    best_val_roc, best_val_f1, best_state = -1.0, -1.0, copy.deepcopy(model.state_dict())

    for _ in range(epochs):
        model.train()
        rng.shuffle(tr)
        for i in range(0, len(tr), 64):
            b = tr[i:i + 64]
            x, ei, ea, bv, y = collate_causal_batch(b, edge_dim=edge_dim)
            opt.zero_grad()
            loss = criterion(model.forward_logits(x, ei, bv, edge_attr=ea, num_graphs=len(b)), y)
            loss.backward()
            opt.step()
        sched.step()
        vp = predict(va)
        vf1 = float(f1_score(vy, (vp >= 0.5).astype(int), zero_division=0))
        vroc = float(roc_auc_score(vy, vp)) if len(np.unique(vy)) > 1 else vf1
        if (vroc > best_val_roc + 1e-4) or (abs(vroc - best_val_roc) <= 1e-4 and vf1 >= best_val_f1):
            best_val_roc = vroc
            best_val_f1 = vf1
            best_state = copy.deepcopy(model.state_dict())

    model.load_state_dict(best_state)
    val_probs = predict(va)
    th = tune_threshold_val_only(vy, val_probs)
    test_probs = predict(te)
    metrics = compute_binary_metrics(ty, test_probs, threshold=th)

    if save_ckpt_path:
        os.makedirs(os.path.dirname(save_ckpt_path), exist_ok=True)
        torch.save(
            {
                "version": "v3.0-causal-bidirectional",
                "seed": seed,
                "node_in_dim": CAUSAL_NODE_FEAT_DIM,
                "edge_in_dim": edge_dim,
                "hidden_dim": 64,
                "num_layers": 3,
                "bidirectional": bidirectional,
                "threshold": th,
                "val_f1": round(best_val_f1, 4),
                "test_metrics": metrics,
                "model_state_dict": best_state,
            },
            save_ckpt_path,
        )

    return metrics, test_probs


def train_and_eval_mlp(
    train_gs: List[Dict[str, Any]],
    val_gs: List[Dict[str, Any]],
    test_gs: List[Dict[str, Any]],
    edge_dim: int = CAUSAL_EDGE_FEAT_DIM,
    epochs: int = 35,
    seed: int = 42,
) -> Tuple[Dict[str, Any], np.ndarray]:
    set_all_seeds(seed)
    X_tr = torch.tensor(np.array([extract_pooled_summary(g, CAUSAL_NODE_FEAT_DIM, edge_dim) for g in train_gs]))
    y_tr = torch.tensor([[float(g["y"].item())] for g in train_gs])
    X_va = torch.tensor(np.array([extract_pooled_summary(g, CAUSAL_NODE_FEAT_DIM, edge_dim) for g in val_gs]))
    y_va = np.array([int(g["y"].item()) for g in val_gs])
    X_te = torch.tensor(np.array([extract_pooled_summary(g, CAUSAL_NODE_FEAT_DIM, edge_dim) for g in test_gs]))
    y_te = np.array([int(g["y"].item()) for g in test_gs])

    mlp = GraphLevelMLP(in_dim=X_tr.size(1))
    n_pos = int(y_tr.sum().item())
    n_neg = len(train_gs) - n_pos
    crit = nn.BCEWithLogitsLoss(pos_weight=torch.tensor([max(0.5, min(4.0, n_neg / max(n_pos, 1)))]))
    opt = optim.AdamW(mlp.parameters(), lr=0.0025, weight_decay=1e-4)
    rng = np.random.default_rng(seed)

    for _ in range(epochs):
        mlp.train()
        perm = rng.permutation(len(X_tr))
        for i in range(0, len(X_tr), 64):
            idx = perm[i:i + 64]
            opt.zero_grad()
            loss = crit(mlp.forward_logits(X_tr[idx]), y_tr[idx])
            loss.backward()
            opt.step()

    mlp.eval()
    with torch.no_grad():
        va_p = torch.sigmoid(mlp.forward_logits(X_va)).numpy().flatten()
        te_p = torch.sigmoid(mlp.forward_logits(X_te)).numpy().flatten()
    th = tune_threshold_val_only(y_va, va_p)
    return compute_binary_metrics(y_te, te_p, threshold=th), te_p


def eval_existing_v1_checkpoint(test_gs: List[Dict[str, Any]]) -> Tuple[Dict[str, Any], np.ndarray]:
    """Evaluates the untouched committed v1 ebpf_gnn_best.pt checkpoint on Challenge v3 test graphs."""
    v1_path = os.path.join(BASE_DIR, "gnn_engine", "weights", "ebpf_gnn_best.pt")
    ckpt = torch.load(v1_path, map_location="cpu", weights_only=True)
    v1_model = GraphSAGEAnomalyDetector(
        node_in_dim=int(ckpt.get("node_in_dim", NODE_FEAT_DIM)),
        edge_in_dim=int(ckpt.get("edge_in_dim", EDGE_FEAT_DIM)),
        hidden_dim=int(ckpt.get("hidden_dim", 64)),
        num_layers=int(ckpt.get("num_layers", 3)),
        dropout=0.0,
    )
    v1_model.load_state_dict(ckpt["model_state_dict"])
    v1_model.eval()
    th = float(ckpt.get("threshold", 0.70))

    probs = []
    with torch.inference_mode():
        for g in test_gs:
            x = g["x"]
            ei = g["edge_index"]
            ea = g["edge_attr"][:, :EDGE_FEAT_DIM]  # v1 expects 10 edge features
            batch = torch.zeros(x.size(0), dtype=torch.long)
            p = float(v1_model(x, ei, batch, edge_attr=ea, num_graphs=1).item())
            probs.append(p)
    probs_arr = np.array(probs, dtype=np.float32)
    y_te = np.array([int(g["y"].item()) for g in test_gs])
    return compute_binary_metrics(y_te, probs_arr, threshold=th), probs_arr


# ------------------------------------------------------------------
# Strict Causal Isomorphism Suite (100% Row-Identical Node Multisets)
# ------------------------------------------------------------------
def build_strict_isomorphism_pairs(n_pairs_per_type: int = 120, seed: int = 2026) -> List[Dict[str, Any]]:
    """
    Constructs two classes of structurally non-isomorphic but node-multiset-identical pairs:
      1) Direct 1-hop boundary swap:
         Benign: proc_iso -> file_safe; proc_host -> file_host(/etc/passwd)
         Attack: proc_iso -> file_host(/etc/passwd); proc_host -> file_safe
      2) 2-hop Docker Socket breakout chain vs Authorized Docker CI + idle host daemon:
         Node set: {proc_iso(container), sock(/var/run/docker.sock), proc_host_worker(host_ns), file_log}
         Benign: proc_iso -> docker.sock; proc_host_worker -> file_log  (docker.sock NOT upstream of proc_host_worker!)
         Attack: proc_iso -> docker.sock -> proc_host_worker; file_log detached from host/or touched via proc_iso -> file_log?
         Keep exact edge counts & endpoint event types identical:
           Benign: proc_iso -EXEC-> proc_local(docker) -SOCK-> docker.sock ; proc_host -WRITE-> file_log
           Wait: to keep exact 10-dim edge multiset identical:
             Edges in BOTH = [CLONE, SOCK_CREATE, EXECVE, VFS_WRITE]
             Benign: proc_iso -CLONE-> proc_app; proc_iso -SOCK-> docker.sock; proc_host -EXEC-> bin_host; proc_host -WRITE-> file_log
             Attack: proc_iso -SOCK-> docker.sock; proc_iso -CLONE-> proc_host; proc_host -EXEC-> bin_host; proc_host -WRITE-> file_log
             Notice here proc_app sits in isolated NS vs proc_host! Both graphs have identical 6 nodes and identical 4 edge event types!
    """
    ds = []
    rng = random.Random(seed)
    for i in range(n_pairs_per_type):
        ns = 4026560000 + i
        # Pair 1: 1-hop Host File Write Isomorphism
        for is_attack in (0, 1):
            g = nx.MultiDiGraph()
            g.add_node("proc_iso", entity_type=0, uid=0, gid=0, cap_effective=0x00200000, is_host_ns=False, mnt_ns_id=ns, path="/bin/worker", comm="worker")
            g.add_node("proc_host", entity_type=0, uid=0, gid=0, cap_effective=0x0, is_host_ns=True, mnt_ns_id=HOST_NS_ID, path="/usr/sbin/cron", comm="cron")
            g.add_node("file_safe", entity_type=1, uid=0, gid=0, cap_effective=0x0, is_host_ns=False, mnt_ns_id=ns, path="/var/log/csi.log", comm="csi.log")
            g.add_node("file_host", entity_type=1, uid=0, gid=0, cap_effective=0x0, is_host_ns=True, mnt_ns_id=HOST_NS_ID, path="/etc/passwd", comm="passwd")
            if is_attack == 0:
                g.add_edge("proc_iso", "file_safe", event_type=EventType.VFS_WRITE, action="WRITE", bytes=256, duration_ns=1000)
                g.add_edge("proc_host", "file_host", event_type=EventType.VFS_WRITE, action="WRITE", bytes=256, duration_ns=1000)
            else:
                g.add_edge("proc_iso", "file_host", event_type=EventType.VFS_WRITE, action="WRITE", bytes=256, duration_ns=1000)
                g.add_edge("proc_host", "file_safe", event_type=EventType.VFS_WRITE, action="WRITE", bytes=256, duration_ns=1000)
            td = causal_graph_to_tensors(g, label=is_attack, scenario="iso_1hop", family="iso_1hop")
            td["signature"] = compute_causal_graph_signature(td)
            ds.append(td)

        # Pair 2: PTRACE Same-NS vs Cross-NS Injection (identical nodes + identical edge types)
        for is_attack in (0, 1):
            g = nx.MultiDiGraph()
            g.add_node("proc_dbg", entity_type=0, uid=1000, gid=1000, cap_effective=0x00080000, is_host_ns=False, mnt_ns_id=ns, path="/usr/bin/dlv", comm="dlv")
            g.add_node("proc_app", entity_type=0, uid=1000, gid=1000, cap_effective=0x0, is_host_ns=False, mnt_ns_id=ns, path="/app/server", comm="app_srv")
            g.add_node("proc_host", entity_type=0, uid=0, gid=0, cap_effective=0x0, is_host_ns=True, mnt_ns_id=HOST_NS_ID, path="/usr/bin/kubelet", comm="kubelet")
            g.add_node("file_log", entity_type=1, uid=0, gid=0, cap_effective=0x0, is_host_ns=False, mnt_ns_id=ns, path="/var/log/app.log", comm="app.log")
            # Common non-ptrace edges keeping in/out degree distributions balanced!
            if is_attack == 0:
                g.add_edge("proc_dbg", "proc_app", event_type=EventType.PTRACE, action="PTRACE_INJECT", bytes=128, duration_ns=1000)
                g.add_edge("proc_app", "file_log", event_type=EventType.VFS_WRITE, action="WRITE", bytes=256, duration_ns=1000)
                g.add_edge("proc_host", "file_log", event_type=EventType.VFS_WRITE, action="WRITE", bytes=256, duration_ns=1000)
            else:
                g.add_edge("proc_dbg", "proc_host", event_type=EventType.PTRACE, action="PTRACE_INJECT", bytes=128, duration_ns=1000)
                g.add_edge("proc_app", "file_log", event_type=EventType.VFS_WRITE, action="WRITE", bytes=256, duration_ns=1000)
                g.add_edge("proc_host", "file_log", event_type=EventType.VFS_WRITE, action="WRITE", bytes=256, duration_ns=1000)
            td = causal_graph_to_tensors(g, label=is_attack, scenario="iso_ptrace", family="iso_ptrace")
            td["signature"] = compute_causal_graph_signature(td)
            ds.append(td)

    rng.shuffle(ds)
    return ds


def run_complete_validation_suite() -> Dict[str, Any]:
    t0 = time.perf_counter()
    print("[1/5] Generating/Loading Challenge Corpus v3 (seed=2026)...")
    v3_info = build_and_export_v3_corpus(seed=2026)
    pt_bundle = torch.load(v3_info["pt_path"], map_location="cpu", weights_only=False)
    train_gs = pt_bundle["train"]
    val_gs = pt_bundle["val"]
    test_gs = pt_bundle["test"]

    y_tr = np.array([int(g["y"].item()) for g in train_gs])
    y_va = np.array([int(g["y"].item()) for g in val_gs])
    y_te = np.array([int(g["y"].item()) for g in test_gs])
    X_tr = np.array([extract_pooled_summary(g) for g in train_gs])
    X_va = np.array([extract_pooled_summary(g) for g in val_gs])
    X_te = np.array([extract_pooled_summary(g) for g in test_gs])

    # ------------------------------------------------------------------
    # [2/5] Multi-Seed Baseline Comparison on Challenge Corpus v3
    # ------------------------------------------------------------------
    print(f"[2/5] Running 5-Seed Baseline Comparison on Challenge Test Split (n={len(test_gs)})...")
    baseline_runs: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    # Deterministic rules & existing v1 model (single deterministic pass)
    v1_metrics, v1_probs = eval_existing_v1_checkpoint(test_gs)
    x_max_te = X_te[:, CAUSAL_NODE_FEAT_DIM : 2 * CAUSAL_NODE_FEAT_DIM]
    rule_metrics = {
        "existing_v1_checkpoint": v1_metrics,
        "rule_uid0": compute_binary_metrics(y_te, (x_max_te[:, 6] > 0.5).astype(float), 0.5),
        "rule_host_ns": compute_binary_metrics(y_te, (x_max_te[:, 10] > 0.5).astype(float), 0.5),
        "rule_capabilities": compute_binary_metrics(y_te, ((x_max_te[:, 7] > 0.5) | (x_max_te[:, 8] > 0.5)).astype(float), 0.5),
        "rule_combined_invariant": compute_binary_metrics(
            y_te, ((x_max_te[:, 10] > 0.5) | (x_max_te[:, 7] > 0.5) | (x_max_te[:, 8] > 0.5)).astype(float), 0.5
        ),
    }

    # Per-family FPR breakdown for v1 vs v3 best seed (seed=42)
    v1_family_stats = defaultdict(lambda: {"total": 0, "correct": 0, "fp_or_fn": 0})
    for g, p in zip(test_gs, v1_probs):
        fam = g["family"]
        lbl = int(g["y"].item())
        pred = int(p >= v1_metrics["threshold"])
        v1_family_stats[fam]["total"] += 1
        if pred == lbl:
            v1_family_stats[fam]["correct"] += 1
        else:
            v1_family_stats[fam]["fp_or_fn"] += 1

    v3_ckpt_path = os.path.join(BASE_DIR, "gnn_engine", "weights", "ebpf_gnn_v3_causal.pt")
    v3_seed42_probs = None

    for seed in EVAL_SEEDS:
        rf = RandomForestClassifier(n_estimators=200, random_state=seed)
        rf.fit(X_tr, y_tr)
        rf_th = tune_threshold_val_only(y_va, rf.predict_proba(X_va)[:, 1])
        baseline_runs["random_forest"].append(compute_binary_metrics(y_te, rf.predict_proba(X_te)[:, 1], rf_th))

        xgb = XGBClassifier(n_estimators=200, max_depth=4, learning_rate=0.08, random_state=seed, eval_metric="logloss")
        xgb.fit(X_tr, y_tr)
        xgb_th = tune_threshold_val_only(y_va, xgb.predict_proba(X_va)[:, 1])
        baseline_runs["xgboost"].append(compute_binary_metrics(y_te, xgb.predict_proba(X_te)[:, 1], xgb_th))

        mlp_m, _ = train_and_eval_mlp(train_gs, val_gs, test_gs, epochs=35, seed=seed)
        baseline_runs["graph_level_mlp"].append(mlp_m)

        uni_m, _ = train_and_eval_causal_gnn(
            train_gs, val_gs, test_gs, mode="full_bidirectional", bidirectional=False, epochs=30, seed=seed
        )
        baseline_runs["graphsage_unidirectional_v3"].append(uni_m)

        bi_m, bi_probs = train_and_eval_causal_gnn(
            train_gs, val_gs, test_gs, mode="full_bidirectional", bidirectional=True, epochs=30, seed=seed,
            save_ckpt_path=v3_ckpt_path if seed == 42 else "",
        )
        baseline_runs["graphsage_bidirectional_v3"].append(bi_m)
        if seed == 42:
            v3_seed42_probs = (bi_probs, bi_m["threshold"])

    v3_family_stats = defaultdict(lambda: {"total": 0, "correct": 0, "fp_or_fn": 0})
    probs42, th42 = v3_seed42_probs
    for g, p in zip(test_gs, probs42):
        fam = g["family"]
        lbl = int(g["y"].item())
        pred = int(p >= th42)
        v3_family_stats[fam]["total"] += 1
        if pred == lbl:
            v3_family_stats[fam]["correct"] += 1
        else:
            v3_family_stats[fam]["fp_or_fn"] += 1

    baseline_summary = dict(rule_metrics)
    for k, runs in baseline_runs.items():
        baseline_summary[k] = aggregate_seed_runs(runs)

    # ------------------------------------------------------------------
    # [3/5] 5-Seed Graph Contribution Ablations on Challenge Corpus v3
    # ------------------------------------------------------------------
    print("[3/5] Running 5-Seed Graph Contribution Ablations...")
    ablation_configs = [
        ("full_bidirectional_causal", "full_bidirectional", True),
        ("unidirectional_causal", "full_bidirectional", False),
        ("without_causal_edge_flags", "without_causal_edge_flags", True),
        ("without_edge_features", "without_edge_features", True),
        ("without_host_ns", "without_host_ns", True),
        ("without_capabilities", "without_capabilities", True),
        ("without_sensitive_path", "without_sensitive_path", True),
        ("without_message_passing", "without_message_passing", True),
        ("random_topology_independent", "random_topology_independent", True),
    ]
    ablation_summary = {}
    for label, mode, bidir in ablation_configs:
        runs = []
        for seed in EVAL_SEEDS:
            m, _ = train_and_eval_causal_gnn(
                train_gs, val_gs, test_gs, mode=mode, bidirectional=bidir, epochs=30, seed=seed
            )
            runs.append(m)
        ablation_summary[label] = aggregate_seed_runs(runs)
    ablation_summary["graph_level_mlp"] = baseline_summary["graph_level_mlp"]

    # ------------------------------------------------------------------
    # [4/5] Controlled Strict Isomorphism Test (With & Without Boundary Edge Flags!)
    # ------------------------------------------------------------------
    print("[4/5] Running 3-Seed Strict Causal Isomorphism Suite...")
    iso_ds = build_strict_isomorphism_pairs(n_pairs_per_type=120, seed=2026)
    n_tr, n_va = int(0.6 * len(iso_ds)), int(0.2 * len(iso_ds))
    iso_tr, iso_va, iso_te = iso_ds[:n_tr], iso_ds[n_tr:n_tr + n_va], iso_ds[n_tr + n_va:]
    # Also compute base-10 version (without causal edge dims 10..13) to test bidirectional MP independently!
    iso_tr_no14 = [apply_causal_ablation(g, "without_causal_edge_flags", 0, i) for i, g in enumerate(iso_tr)]
    iso_va_no14 = [apply_causal_ablation(g, "without_causal_edge_flags", 0, i) for i, g in enumerate(iso_va)]
    iso_te_no14 = [apply_causal_ablation(g, "without_causal_edge_flags", 0, i) for i, g in enumerate(iso_te)]

    iso_y_tr = np.array([int(g["y"].item()) for g in iso_tr])
    iso_y_va = np.array([int(g["y"].item()) for g in iso_va])
    iso_y_te = np.array([int(g["y"].item()) for g in iso_te])
    iso_X_tr_no14 = np.array([extract_pooled_summary(apply_causal_ablation(g, "without_causal_edge_flags", 0, i)) for i, g in enumerate(iso_tr)])
    iso_X_va_no14 = np.array([extract_pooled_summary(apply_causal_ablation(g, "without_causal_edge_flags", 0, i)) for i, g in enumerate(iso_va)])
    iso_X_te_no14 = np.array([extract_pooled_summary(apply_causal_ablation(g, "without_causal_edge_flags", 0, i)) for i, g in enumerate(iso_te)])

    iso_runs: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for seed in [42, 101, 202]:
        rf = RandomForestClassifier(n_estimators=100, random_state=seed).fit(iso_X_tr_no14, iso_y_tr)
        rf_th = tune_threshold_val_only(iso_y_va, rf.predict_proba(iso_X_va_no14)[:, 1])
        iso_runs["random_forest_base10"].append(compute_binary_metrics(iso_y_te, rf.predict_proba(iso_X_te_no14)[:, 1], rf_th))

        xgb = XGBClassifier(n_estimators=100, max_depth=4, random_state=seed, eval_metric="logloss").fit(iso_X_tr_no14, iso_y_tr)
        xgb_th = tune_threshold_val_only(iso_y_va, xgb.predict_proba(iso_X_va_no14)[:, 1])
        iso_runs["xgboost_base10"].append(compute_binary_metrics(iso_y_te, xgb.predict_proba(iso_X_te_no14)[:, 1], xgb_th))

        mlp_m, _ = train_and_eval_mlp(iso_tr_no14, iso_va_no14, iso_te_no14, epochs=30, seed=seed)
        iso_runs["graph_mlp_base10"].append(mlp_m)

        for name, ds_tr, ds_va, ds_te, mode, bidir in [
            ("graphsage_no_mp_base10", iso_tr_no14, iso_va_no14, iso_te_no14, "without_message_passing", True),
            ("graphsage_random_topo_base10", iso_tr_no14, iso_va_no14, iso_te_no14, "random_topology_independent", True),
            ("graphsage_unidirectional_base10", iso_tr_no14, iso_va_no14, iso_te_no14, "full_bidirectional", False),
            ("graphsage_bidirectional_base10", iso_tr_no14, iso_va_no14, iso_te_no14, "full_bidirectional", True),
            ("graphsage_unidirectional_14dim", iso_tr, iso_va, iso_te, "full_bidirectional", False),
            ("graphsage_bidirectional_14dim", iso_tr, iso_va, iso_te, "full_bidirectional", True),
        ]:
            m, _ = train_and_eval_causal_gnn(ds_tr, ds_va, ds_te, mode=mode, bidirectional=bidir, epochs=30, seed=seed)
            iso_runs[name].append(m)

    iso_summary = {k: aggregate_seed_runs(v) for k, v in iso_runs.items()}

    # ------------------------------------------------------------------
    # [5/5] Held-Out Unseen Workload Families & 6-Fold LOAO Generalization
    # ------------------------------------------------------------------
    print("[5/5] Running Held-Out Workload Families & 6-Fold LOAO Evaluation...")
    all_v3 = train_gs + val_gs + test_gs
    heldout_fams = {"benign_host_monitoring", "benign_docker_ci", "attack_stealth_setns"}
    ho_tr_val = [g for g in all_v3 if g["family"] not in heldout_fams]
    ho_te = [g for g in all_v3 if g["family"] in heldout_fams]
    from daemon.challenge_corpus import split_dataset_stratified_by_signature
    ho_tr, ho_va, ho_extra = split_dataset_stratified_by_signature(ho_tr_val, val_ratio=0.2, test_ratio=0.0, seed=2026)
    ho_tr = ho_tr + ho_extra  # val_ratio=0.2, test_ratio=0.0 guarantees 0% overlap

    ho_y_tr = np.array([int(g["y"].item()) for g in ho_tr])
    ho_y_va = np.array([int(g["y"].item()) for g in ho_va])
    ho_y_te = np.array([int(g["y"].item()) for g in ho_te])
    ho_X_tr = np.array([extract_pooled_summary(g) for g in ho_tr])
    ho_X_va = np.array([extract_pooled_summary(g) for g in ho_va])
    ho_X_te = np.array([extract_pooled_summary(g) for g in ho_te])

    heldout_runs: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for seed in [42, 101, 202]:
        rf = RandomForestClassifier(n_estimators=150, random_state=seed).fit(ho_X_tr, ho_y_tr)
        rf_th = tune_threshold_val_only(ho_y_va, rf.predict_proba(ho_X_va)[:, 1])
        heldout_runs["random_forest"].append(compute_binary_metrics(ho_y_te, rf.predict_proba(ho_X_te)[:, 1], rf_th))

        xgb = XGBClassifier(n_estimators=150, max_depth=4, random_state=seed, eval_metric="logloss").fit(ho_X_tr, ho_y_tr)
        xgb_th = tune_threshold_val_only(ho_y_va, xgb.predict_proba(ho_X_va)[:, 1])
        heldout_runs["xgboost"].append(compute_binary_metrics(ho_y_te, xgb.predict_proba(ho_X_te)[:, 1], xgb_th))

        mlp_m, _ = train_and_eval_mlp(ho_tr, ho_va, ho_te, epochs=30, seed=seed)
        heldout_runs["graph_level_mlp"].append(mlp_m)

        no_mp_m, _ = train_and_eval_causal_gnn(ho_tr, ho_va, ho_te, mode="without_message_passing", bidirectional=True, epochs=30, seed=seed)
        heldout_runs["graphsage_no_mp"].append(no_mp_m)

        uni_m, _ = train_and_eval_causal_gnn(ho_tr, ho_va, ho_te, mode="full_bidirectional", bidirectional=False, epochs=30, seed=seed)
        heldout_runs["graphsage_unidirectional_v3"].append(uni_m)

        bi_m, _ = train_and_eval_causal_gnn(ho_tr, ho_va, ho_te, mode="full_bidirectional", bidirectional=True, epochs=30, seed=seed)
        heldout_runs["graphsage_bidirectional_v3"].append(bi_m)

    heldout_summary = {k: aggregate_seed_runs(v) for k, v in heldout_runs.items()}

    # 6-Fold LOAO Evaluation (evaluated against unseen attack family + untouched challenge benign test split)
    test_benign = [g for g in test_gs if int(g["y"].item()) == 0]
    loao_summary = {}
    for target_att in V3_ATTACK_FAMILIES:
        tr_sub = [g for g in train_gs if g["family"] != target_att]
        va_sub = [g for g in val_gs if g["family"] != target_att]
        te_att = [g for g in all_v3 if g["family"] == target_att]
        loao_te = te_att + test_benign
        ly_tr = np.array([int(g["y"].item()) for g in tr_sub])
        ly_va = np.array([int(g["y"].item()) for g in va_sub])
        ly_te = np.array([int(g["y"].item()) for g in loao_te])
        lX_tr = np.array([extract_pooled_summary(g) for g in tr_sub])
        lX_va = np.array([extract_pooled_summary(g) for g in va_sub])
        lX_te = np.array([extract_pooled_summary(g) for g in loao_te])

        bi_m, _ = train_and_eval_causal_gnn(tr_sub, va_sub, loao_te, mode="full_bidirectional", bidirectional=True, epochs=30, seed=42)
        uni_m, _ = train_and_eval_causal_gnn(tr_sub, va_sub, loao_te, mode="full_bidirectional", bidirectional=False, epochs=30, seed=42)
        nomp_m, _ = train_and_eval_causal_gnn(tr_sub, va_sub, loao_te, mode="without_message_passing", bidirectional=True, epochs=30, seed=42)
        xgb_l = XGBClassifier(n_estimators=150, max_depth=4, random_state=42, eval_metric="logloss").fit(lX_tr, ly_tr)
        xgb_th = tune_threshold_val_only(ly_va, xgb_l.predict_proba(lX_va)[:, 1])
        xgb_m = compute_binary_metrics(ly_te, xgb_l.predict_proba(lX_te)[:, 1], xgb_th)

        loao_summary[target_att] = {
            "unseen_attack_count": len(te_att),
            "test_benign_count": len(test_benign),
            "graphsage_bidirectional_v3": bi_m,
            "graphsage_unidirectional_v3": uni_m,
            "graphsage_no_mp": nomp_m,
            "xgboost": xgb_m,
        }

    elapsed = round(time.perf_counter() - t0, 2)
    report = {
        "metadata": CORPUS_V3_METADATA,
        "dataset_info": v3_info,
        "v3_checkpoint_path": v3_ckpt_path,
        "eval_seeds": EVAL_SEEDS,
        "runtime_seconds": elapsed,
        "per_family_test_breakdown": {
            "existing_v1_checkpoint": dict(v1_family_stats),
            "graphsage_bidirectional_v3_seed42": dict(v3_family_stats),
        },
        "baseline_comparison_5seeds": baseline_summary,
        "graph_ablation_5seeds": ablation_summary,
        "strict_isomorphism_3seeds": iso_summary,
        "heldout_families_3seeds": {
            "heldout_families": sorted(heldout_fams),
            "test_count": len(ho_te),
            "results": heldout_summary,
        },
        "loao_6families": loao_summary,
    }

    out_json = os.path.join(BASE_DIR, "data", "research_validation_results.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"[+] Completed full validation suite in {elapsed}s -> {out_json}")
    return report


if __name__ == "__main__":
    run_complete_validation_suite()
