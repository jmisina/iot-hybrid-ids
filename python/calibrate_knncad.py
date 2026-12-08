"""
Offline calibration for Tier 2 Probabilistic Model (KNN-CAD from part2).

1. Loads pure Benign training features (train_benign_features.csv) and
   mixed validation features (val_mixed_features.csv).
2. Applies log1p(max(0, x)) to continuous/count features (indices 0..15)
   and fits StandardScaler strictly on Benign training data -> models/scaler.json.
3. Selects a clean, representative reference window R of size W (default 500)
   preserving Benign traffic diversity across training scenarios.
4. Precomputes leave-one-out k-NN Non-Conformity Measures (alpha_ref) and sorts
   them ascending for O(log W) conformal p-value lookup in both Python and C++20.
5. Validates KNN-CAD on val_mixed_features.csv and exports:
   - models/scaler.json
   - models/knncad_ref.json
   - models/knncad_calibration_report.json
"""

import json
from pathlib import Path
import time

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler


LOG1P_INDICES = list(range(16))


def transform_features(X: np.ndarray) -> np.ndarray:
    X_out = X.astype(np.float64, copy=True)
    X_out[:, LOG1P_INDICES] = np.log1p(np.maximum(0.0, X_out[:, LOG1P_INDICES]))
    return X_out


def evaluate_epsilon(y_true: np.ndarray, p_values: np.ndarray, eps: float) -> dict:
    y_pred = (p_values < eps).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    return {
        "epsilon": float(eps),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1_malicious": float(f1_score(y_true, y_pred, zero_division=0)),
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "weighted_f1": float(
            f1_score(y_true, y_pred, average="weighted", zero_division=0)
        ),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    proc_dir = root / "data" / "processed"
    models_dir = root / "models"
    models_dir.mkdir(parents=True, exist_ok=True)

    cfg = json.loads((root / "configs" / "heuristics.json").read_text(encoding="utf-8"))
    k = int(cfg["knncad"]["k"])
    window_size = int(cfg["knncad"]["window_size"])
    eps_pass = float(cfg["knncad"]["epsilon_pass"])
    eps_susp = float(cfg["knncad"]["epsilon_suspicious"])

    t0 = time.time()
    print("[LOAD] Reading train_benign_features.csv and val_mixed_features.csv ...")
    df_train = pd.read_csv(proc_dir / "train_benign_features.csv")
    df_val = pd.read_csv(proc_dir / "val_mixed_features.csv")

    meta_cols = ["is_anomaly", "detailed_label", "scenario"]
    feature_cols = [c for c in df_train.columns if c not in meta_cols]
    d = len(feature_cols)

    X_train_raw = df_train[feature_cols].to_numpy(dtype=np.float64)
    X_val_raw = df_val[feature_cols].to_numpy(dtype=np.float64)
    y_val = df_val["is_anomaly"].to_numpy(dtype=np.int32)

    # 1. Transform & fit StandardScaler strictly on Benign training data
    X_train_t = transform_features(X_train_raw)
    X_val_t = transform_features(X_val_raw)

    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train_t)
    X_val_s = scaler.transform(X_val_t)

    # 2. Sample clean reference window R of size W (preserve exchangeability + min 4% per scenario so k=3 neighbors exist)
    rng = np.random.default_rng(42)
    scenarios = df_train["scenario"].to_numpy()
    idx_34 = np.where(scenarios == "capture_34_1")[0]
    idx_11 = np.where(scenarios == "capture_1_1")[0]

    n_34 = min(len(idx_34), max(20, int(window_size * 0.04)))
    n_11 = min(len(idx_11), window_size - n_34)
    sel_34 = rng.choice(idx_34, size=n_34, replace=False) if n_34 > 0 else np.array([], dtype=int)
    sel_11 = rng.choice(idx_11, size=n_11, replace=False) if n_11 > 0 else np.array([], dtype=int)
    ref_indices = np.concatenate([sel_11, sel_34])
    ref_points = X_train_s[ref_indices]  # (W, d)
    W = len(ref_points)
    print(f"[REF]  Built clean reference window: W={W} (capture_1_1={len(sel_11)}, capture_34_1={len(sel_34)})")

    # 3. Compute leave-one-out k-NN NCM (alpha_ref) inside R
    nn = NearestNeighbors(n_neighbors=k + 1, metric="euclidean", algorithm="brute")
    nn.fit(ref_points)
    dists_ref, _ = nn.kneighbors(ref_points, n_neighbors=k + 1)
    # Column 0 is self (distance 0), columns 1..k are the k nearest other reference points
    alpha_ref = np.sum(dists_ref[:, 1 : k + 1], axis=1)
    sorted_alphas = np.sort(alpha_ref)

    # 4. Validate KNN-CAD on val_mixed_features.csv
    print(f"[VAL]  Scoring {len(X_val_s):,} validation flows with KNN-CAD (k={k}, W={W}) ...")
    t_val = time.time()
    dists_val, _ = nn.kneighbors(X_val_s, n_neighbors=k)
    alpha_val = np.sum(dists_val, axis=1)

    # Conformal p-value: (|{i : alpha_ref[i] >= alpha_t}| + 1) / (W + 1)
    idx_ge = np.searchsorted(sorted_alphas, alpha_val, side="left")
    count_ge = W - idx_ge
    p_values = (count_ge + 1.0) / (W + 1.0)
    anomaly_scores = 1.0 - p_values
    val_sec = time.time() - t_val

    roc_auc = float(roc_auc_score(y_val, anomaly_scores))
    pr_auc = float(average_precision_score(y_val, anomaly_scores))
    print(f"[VAL]  Done in {val_sec:.2f}s | ROC AUC = {roc_auc:.6f}, PR AUC = {pr_auc:.6f}")

    eps_results = {}
    for eps in (0.01, 0.02, 0.05, 0.10):
        res = evaluate_epsilon(y_val, p_values, eps)
        eps_results[f"eps_{eps:.2f}"] = res
        print(
            f"       eps={eps:.2f}: Acc={res['accuracy']:.4f}, Prec={res['precision']:.4f}, "
            f"Rec={res['recall']:.4f}, F1={res['f1_malicious']:.4f}, "
            f"MacroF1={res['macro_f1']:.4f} (FP={res['fp']:,}, FN={res['fn']:,})"
        )

    # 5. Export scaler.json and knncad_ref.json
    scaler_payload = {
        "feature_names": feature_cols,
        "log1p_indices": LOG1P_INDICES,
        "mean": scaler.mean_.tolist(),
        "scale": scaler.scale_.tolist(),
    }
    (models_dir / "scaler.json").write_text(
        json.dumps(scaler_payload, indent=2), encoding="utf-8"
    )

    knncad_payload = {
        "k": k,
        "window_size": W,
        "n_features": d,
        "epsilon_pass": eps_pass,
        "epsilon_suspicious": eps_susp,
        "sorted_alphas": sorted_alphas.tolist(),
        "reference_points": ref_points.tolist(),
    }
    (models_dir / "knncad_ref.json").write_text(
        json.dumps(knncad_payload), encoding="utf-8"
    )

    report = {
        "train_benign_rows": int(len(X_train_s)),
        "val_mixed_rows": int(len(X_val_s)),
        "n_features": d,
        "k": k,
        "window_size": W,
        "val_scoring_sec": round(val_sec, 2),
        "total_time_sec": round(time.time() - t0, 2),
        "val_roc_auc": roc_auc,
        "val_pr_auc": pr_auc,
        "epsilon_results": eps_results,
    }
    (models_dir / "knncad_calibration_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print("[DONE] Exported scaler.json, knncad_ref.json, knncad_calibration_report.json")


if __name__ == "__main__":
    main()
