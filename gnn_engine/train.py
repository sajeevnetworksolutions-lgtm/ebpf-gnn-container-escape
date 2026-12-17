"""
eBPF-GNN: Reproducible Model Training & Zero-Day Generalization Pipeline
Trains the Edge-Conditioned GraphSAGE Anomaly Detector with:
- Leakage-free signature-grouped train/validation splits
- Weighted BCEWithLogitsLoss (penalizing missed container escapes)
- Leave-One-Attack-Out (LOAO) zero-day generalization evaluation
"""

import os
import random
import time
from typing import Any, Dict, List, Optional
import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from gnn_engine.dataset import (
    EDGE_FEAT_DIM,
    NODE_FEAT_DIM,
    collate_graph_batch,
    compute_graph_signature,
    generate_provenance_dataset,
    split_dataset_without_leakage,
)
from gnn_engine.model import GraphSAGEAnomalyDetector


def set_seed(seed: int = 42):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def select_device(preferred: Optional[str] = None) -> str:
    if preferred:
        return preferred
    return "cuda" if torch.cuda.is_available() else "cpu"


def evaluate(
    model: GraphSAGEAnomalyDetector,
    val_graphs: List[Dict[str, Any]],
    batch_size: int = 32,
    threshold: float = 0.70,
    device: str = "cpu",
) -> Dict[str, Any]:
    model.eval()
    all_preds = []
    all_labels = []
    total_time_ms = 0.0

    with torch.no_grad():
        for i in range(0, len(val_graphs), batch_size):
            batch_list = val_graphs[i:i + batch_size]
            x, edge_index, edge_attr, batch_vec, y = collate_graph_batch(batch_list)
            x = x.to(device)
            edge_index = edge_index.to(device)
            edge_attr = edge_attr.to(device)
            batch_vec = batch_vec.to(device)

            start = time.perf_counter()
            scores = model(
                x,
                edge_index,
                batch_vec,
                edge_attr=edge_attr,
                num_graphs=len(batch_list),
            )
            total_time_ms += (time.perf_counter() - start) * 1000.0

            all_preds.extend(scores.cpu().numpy().flatten())
            all_labels.extend(y.numpy().flatten())

    all_preds = np.array(all_preds)
    all_labels = np.array(all_labels).astype(int)
    binary_preds = (all_preds >= threshold).astype(int)

    acc = accuracy_score(all_labels, binary_preds)
    prec = precision_score(all_labels, binary_preds, zero_division=0)
    rec = recall_score(all_labels, binary_preds, zero_division=0)
    f1 = f1_score(all_labels, binary_preds, zero_division=0)
    try:
        auc = roc_auc_score(all_labels, all_preds)
    except ValueError:
        auc = float("nan")

    cm = confusion_matrix(all_labels, binary_preds, labels=[0, 1])
    tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])
    far = fp / max(fp + tn, 1)
    avg_latency = total_time_ms / max(len(val_graphs), 1)

    return {
        "accuracy": float(acc),
        "precision": float(prec),
        "recall": float(rec),
        "f1": float(f1),
        "roc_auc": float(auc),
        "far": float(far),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "avg_latency_ms": float(avg_latency),
    }


def train_model(
    num_benign: int = 1200,
    num_attacks: int = 600,
    epochs: int = 30,
    batch_size: int = 32,
    lr: float = 0.002,
    threshold: float = 0.70,
    seed: int = 42,
    device: Optional[str] = None,
    output_dir: str = "gnn_engine/weights",
):
    device = select_device(device)
    if device == "cpu":
        torch.set_num_threads(1)
    set_seed(seed)
    os.makedirs(output_dir, exist_ok=True)
    checkpoint_path = os.path.join(output_dir, "ebpf_gnn_best.pt")

    print("[*] Generating Deterministic Provenance Subgraph Training Dataset...")
    dataset = generate_provenance_dataset(num_benign=num_benign, num_attacks=num_attacks, seed=seed)

    train_graphs, val_graphs = split_dataset_without_leakage(dataset, val_ratio=0.2, seed=seed)
    train_sigs = {compute_graph_signature(g) for g in train_graphs}
    val_sigs = {compute_graph_signature(g) for g in val_graphs}
    overlap = len(train_sigs & val_sigs)

    print(
        f"    Total graphs: {len(dataset)} | Train: {len(train_graphs)} ({len(train_sigs)} unique sigs) | "
        f"Val: {len(val_graphs)} ({len(val_sigs)} unique sigs) | Train/Val overlap: {overlap}"
    )

    model = GraphSAGEAnomalyDetector(
        node_in_dim=NODE_FEAT_DIM,
        edge_in_dim=EDGE_FEAT_DIM,
        hidden_dim=64,
        num_layers=3,
        dropout=0.1,
    ).to(device)

    pos_weight = torch.tensor([2.0], device=device)
    criterion = nn.BCEWithLogitsLoss(pos_weight=pos_weight)
    optimizer = optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    scheduler = optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs)

    best_f1 = -1.0
    rng = random.Random(seed)
    print(f"[*] Starting Training for {epochs} Epochs on {device}...")

    for epoch in range(1, epochs + 1):
        model.train()
        rng.shuffle(train_graphs)
        epoch_loss = 0.0
        num_batches = 0

        for i in range(0, len(train_graphs), batch_size):
            batch_list = train_graphs[i:i + batch_size]
            x, edge_index, edge_attr, batch_vec, y = collate_graph_batch(batch_list)
            x = x.to(device)
            edge_index = edge_index.to(device)
            edge_attr = edge_attr.to(device)
            batch_vec = batch_vec.to(device)
            y = y.to(device)

            optimizer.zero_grad()
            logits = model.forward_logits(
                x, edge_index, batch_vec, edge_attr=edge_attr, num_graphs=len(batch_list)
            )
            loss = criterion(logits, y)
            loss.backward()
            optimizer.step()

            epoch_loss += loss.item()
            num_batches += 1

        scheduler.step()
        avg_loss = epoch_loss / max(num_batches, 1)

        if epoch % 5 == 0 or epoch == epochs:
            metrics = evaluate(model, val_graphs, batch_size=batch_size, threshold=threshold, device=device)
            print(
                f"    Epoch {epoch:02d}/{epochs:02d} | Loss: {avg_loss:.4f} | "
                f"Val Acc: {metrics['accuracy']*100:.2f}% | "
                f"Prec: {metrics['precision']*100:.2f}% | "
                f"Rec: {metrics['recall']*100:.2f}% | "
                f"F1: {metrics['f1']:.4f} | "
                f"FAR: {metrics['far']*100:.2f}% | "
                f"Latency: {metrics['avg_latency_ms']:.3f}ms"
            )

            if metrics["f1"] >= best_f1:
                best_f1 = metrics["f1"]
                torch.save({
                    "model_state_dict": model.state_dict(),
                    "metrics": metrics,
                    "node_in_dim": NODE_FEAT_DIM,
                    "edge_in_dim": EDGE_FEAT_DIM,
                    "hidden_dim": 64,
                    "num_layers": 3,
                    "threshold": threshold,
                    "seed": seed,
                    "train_val_sig_overlap": overlap,
                }, checkpoint_path)

    print(f"[+] Training complete. Best model saved to '{checkpoint_path}' (Best F1: {best_f1:.4f})")
    return model, checkpoint_path


def evaluate_leave_one_attack_out(
    num_benign: int = 450,
    num_attacks: int = 250,
    epochs: int = 20,
    threshold: float = 0.70,
    seed: int = 42,
    device: Optional[str] = None,
) -> Dict[str, Dict[str, float]]:
    """
    True Zero-Day Generalization Protocol:
    Holds out each entire attack family in turn, trains only on benign + the other 4 attack
    families, and evaluates zero-day recall on the unseen attack family + benign FAR.
    """
    device = select_device(device)
    if device == "cpu":
        torch.set_num_threads(1)
    dataset = generate_provenance_dataset(num_benign=num_benign, num_attacks=num_attacks, seed=seed)
    attack_families = sorted({g["scenario"] for g in dataset if g["y"].item() == 1})
    benign_graphs = [g for g in dataset if g["y"].item() == 0]
    benign_train, benign_val = split_dataset_without_leakage(benign_graphs, val_ratio=0.3, seed=seed)

    results: Dict[str, Dict[str, float]] = {}
    for held_out in attack_families:
        set_seed(seed)
        train_set = benign_train + [g for g in dataset if g["y"].item() == 1 and g["scenario"] != held_out]
        test_set = benign_val + [g for g in dataset if g["y"].item() == 1 and g["scenario"] == held_out]

        model = GraphSAGEAnomalyDetector(
            node_in_dim=NODE_FEAT_DIM,
            edge_in_dim=EDGE_FEAT_DIM,
            hidden_dim=64,
            num_layers=3,
            dropout=0.1,
        ).to(device)
        criterion = nn.BCEWithLogitsLoss(pos_weight=torch.tensor([2.0], device=device))
        optimizer = optim.AdamW(model.parameters(), lr=0.002, weight_decay=1e-4)
        rng = random.Random(seed)

        for _ in range(epochs):
            model.train()
            rng.shuffle(train_set)
            for i in range(0, len(train_set), 32):
                b = train_set[i:i + 32]
                x, ei, ea, bv, y = collate_graph_batch(b)
                x, ei, ea, bv, y = x.to(device), ei.to(device), ea.to(device), bv.to(device), y.to(device)
                optimizer.zero_grad()
                loss = criterion(model.forward_logits(x, ei, bv, edge_attr=ea, num_graphs=len(b)), y)
                loss.backward()
                optimizer.step()

        metrics = evaluate(model, test_set, threshold=threshold, device=device)
        results[held_out] = metrics
    return results


if __name__ == "__main__":
    train_model()
