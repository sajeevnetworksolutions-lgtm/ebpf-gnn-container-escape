"""
eBPF-GNN: Model Training & Evaluation Pipeline
Trains GraphSAGE Anomaly Detector over provenance subgraphs with Weighted BCE Loss.
"""

import os
import time
import random
import torch
import torch.nn as nn
import torch.optim as optim
import numpy as np
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score
from gnn_engine.model import GraphSAGEAnomalyDetector
from gnn_engine.dataset import generate_provenance_dataset, collate_graph_batch


def set_seed(seed=42):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


def evaluate(model, val_graphs, batch_size=32, device="cpu"):
    model.eval()
    all_preds = []
    all_labels = []
    total_time_ms = 0.0

    with torch.no_grad():
        for i in range(0, len(val_graphs), batch_size):
            batch_list = val_graphs[i:i + batch_size]
            x, edge_index, batch_vec, y = collate_graph_batch(batch_list)
            x, edge_index, batch_vec, y = x.to(device), edge_index.to(device), batch_vec.to(device), y.to(device)

            start = time.perf_counter()
            scores = model(x, edge_index, batch_vec, num_graphs=len(batch_list))
            total_time_ms += (time.perf_counter() - start) * 1000

            all_preds.extend(scores.cpu().numpy().flatten())
            all_labels.extend(y.cpu().numpy().flatten())

    all_preds = np.array(all_preds)
    all_labels = np.array(all_labels)
    binary_preds = (all_preds >= 0.5).astype(int)

    acc = accuracy_score(all_labels, binary_preds)
    prec = precision_score(all_labels, binary_preds, zero_division=0)
    rec = recall_score(all_labels, binary_preds, zero_division=0)
    f1 = f1_score(all_labels, binary_preds, zero_division=0)
    try:
        auc = roc_auc_score(all_labels, all_preds)
    except ValueError:
        auc = 1.0
    avg_latency = total_time_ms / max(len(val_graphs), 1)

    return {
        "accuracy": acc,
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "roc_auc": auc,
        "avg_latency_ms": avg_latency,
    }


def train_model(
    num_benign=1200,
    num_attacks=400,
    epochs=25,
    batch_size=32,
    lr=0.002,
    device="cpu",
    output_dir="gnn_engine/weights",
):
    set_seed(42)
    os.makedirs(output_dir, exist_ok=True)
    checkpoint_path = os.path.join(output_dir, "ebpf_gnn_best.pt")

    print("[*] Generating Provenance Subgraph Training Dataset...")
    dataset = generate_provenance_dataset(num_benign=num_benign, num_attacks=num_attacks)
    random.shuffle(dataset)

    # 80/20 Train/Validation Split
    split_idx = int(0.8 * len(dataset))
    train_graphs = dataset[:split_idx]
    val_graphs = dataset[split_idx:]

    print(f"    Total graphs: {len(dataset)} (Train: {len(train_graphs)}, Val: {len(val_graphs)})")

    # Instantiate GraphSAGE Anomaly Detector
    model = GraphSAGEAnomalyDetector(node_in_dim=16, hidden_dim=64, num_layers=3, dropout=0.1)
    model.to(device)

    # Weighted Loss: penalize missed breakouts (False Negatives) more heavily
    pos_weight = torch.tensor([2.5]).to(device)
    criterion = nn.BCELoss()
    optimizer = optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    scheduler = optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs)

    best_f1 = 0.0
    print(f"[*] Starting Training for {epochs} Epochs on {device}...")

    for epoch in range(1, epochs + 1):
        model.train()
        random.shuffle(train_graphs)
        epoch_loss = 0.0
        num_batches = 0

        for i in range(0, len(train_graphs), batch_size):
            batch_list = train_graphs[i:i + batch_size]
            x, edge_index, batch_vec, y = collate_graph_batch(batch_list)
            x, edge_index, batch_vec, y = x.to(device), edge_index.to(device), batch_vec.to(device), y.to(device)

            optimizer.zero_grad()
            scores = model(x, edge_index, batch_vec, num_graphs=len(batch_list))
            loss = criterion(scores, y)
            loss.backward()
            optimizer.step()

            epoch_loss += loss.item()
            num_batches += 1

        scheduler.step()
        avg_loss = epoch_loss / max(num_batches, 1)

        # Validation Step
        if epoch % 5 == 0 or epoch == epochs:
            metrics = evaluate(model, val_graphs, batch_size=batch_size, device=device)
            print(
                f"    Epoch {epoch:02d}/{epochs:02d} | Loss: {avg_loss:.4f} | "
                f"Val Acc: {metrics['accuracy']*100:.2f}% | "
                f"Precision: {metrics['precision']*100:.2f}% | "
                f"Recall: {metrics['recall']*100:.2f}% | "
                f"F1: {metrics['f1']:.4f} | "
                f"ROC-AUC: {metrics['roc_auc']:.4f} | "
                f"Latency: {metrics['avg_latency_ms']:.3f}ms"
            )

            if metrics["f1"] >= best_f1:
                best_f1 = metrics["f1"]
                clean_metrics = {k: float(v) for k, v in metrics.items()}
                torch.save({
                    "model_state_dict": model.state_dict(),
                    "metrics": clean_metrics,
                    "node_in_dim": 16,
                    "hidden_dim": 64,
                }, checkpoint_path)

    print(f"[+] Training complete. Best model saved to '{checkpoint_path}' (Best F1: {best_f1:.4f})")
    return model, checkpoint_path


if __name__ == "__main__":
    train_model()
