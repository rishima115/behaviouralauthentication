"""Offline evaluation suite comparing Isolation Forest vs One-Class SVM.

Computes FAR, FRR, EER, Precision, Recall, F1, ROC-AUC, and confusion matrices,
then writes JSON metrics + PNG plots into ml_artifacts/ for the dashboard and README.
"""

from __future__ import annotations

import csv
import json
from collections import defaultdict
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import (
    auc,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_curve,
)

from .ml_engine import fit_bundle, score_vector
from .security import FEATURE_NAMES, FEATURE_SPECS


def _clip_features(vec: np.ndarray) -> np.ndarray:
    clipped = vec.copy()
    for idx, name in enumerate(FEATURE_NAMES):
        low, high = FEATURE_SPECS[name]
        clipped[idx] = np.clip(clipped[idx], low, high)
    return clipped


def generate_benchmark_dataset(
    n_users: int = 12,
    enroll_per_user: int = 25,
    genuine_test_per_user: int = 15,
    seed: int = 42,
) -> dict[int, dict[str, np.ndarray]]:
    """Generate reproducible multi-user behavioural profiles for benchmark evaluation.

    Personas emulate distinct real-world typists (fast steady, careful hunt-and-peck,
    high-velocity mouse user, etc.) with realistic intra-user jitter.
    """
    rng = np.random.default_rng(seed)
    dataset: dict[int, dict[str, np.ndarray]] = {}

    for uid in range(n_users):
        # Overlapping cohorts mimic realistic users who share similar typing speed bands
        # (so benchmark error rates aren't artificially 0%).
        cpm = rng.uniform(165, 315)
        error_rate = rng.uniform(0.025, 0.11)
        dwell_avg = rng.uniform(78, 132)
        dwell_std = dwell_avg * rng.uniform(0.20, 0.34)
        dwell_median = dwell_avg * rng.uniform(0.93, 1.03)
        flight_avg = rng.uniform(115, 235)
        flight_std = flight_avg * rng.uniform(0.24, 0.42)
        flight_median = flight_avg * rng.uniform(0.89, 1.01)
        dd_avg = dwell_avg + flight_avg * rng.uniform(0.86, 1.06)
        rhythm_cv = rng.uniform(0.24, 0.50)
        click_dwell = rng.uniform(68, 155)
        click_interval = rng.uniform(650, 1900)
        dbl_click = rng.uniform(0.2, 2.8)
        mouse_vel = rng.uniform(340, 880)
        mouse_vel_std = mouse_vel * rng.uniform(0.30, 0.58)
        straightness = rng.uniform(0.52, 0.86)

        mean = np.array([
            cpm, error_rate, dwell_avg, dwell_std, dwell_median,
            flight_avg, flight_std, flight_median, dd_avg, rhythm_cv,
            click_dwell, click_interval, dbl_click,
            mouse_vel, mouse_vel_std, straightness,
        ], dtype=np.float64)

        # Within-user variance (session fatigue, distraction, posture drift).
        std = np.maximum(mean * rng.uniform(0.18, 0.28, size=len(FEATURE_NAMES)), np.array([
            24, 0.02, 11, 7, 11, 20, 14, 20, 24, 0.07, 14, 150, 0.9, 65, 45, 0.07
        ]))

        enroll = np.vstack([_clip_features(rng.normal(mean, std)) for _ in range(enroll_per_user)])
        # Genuine test windows include slight real-world session shift (1.18x variance).
        genuine = np.vstack([_clip_features(rng.normal(mean, std * 1.18)) for _ in range(genuine_test_per_user)])
        dataset[uid] = {"enroll": enroll, "genuine": genuine, "mean": mean}

    return dataset


def _compute_metrics(y_true: np.ndarray, anomaly_scores: np.ndarray) -> dict[str, Any]:
    """y_true: 0=genuine, 1=impostor. Higher anomaly_scores => more likely impostor."""
    fpr, tpr, thresholds = roc_curve(y_true, anomaly_scores, pos_label=1)
    roc_auc = float(auc(fpr, tpr))

    far = fpr                  # False Acceptance Rate (impostor accepted as genuine)
    frr = 1.0 - tpr            # False Rejection Rate (genuine rejected as impostor)
    eer_idx = int(np.argmin(np.abs(far - frr)))
    eer = float((far[eer_idx] + frr[eer_idx]) / 2.0)
    eer_threshold = float(thresholds[eer_idx])

    y_pred = (anomaly_scores >= eer_threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])

    # Also report metrics at default operational threshold (0.50).
    y_pred_default = (anomaly_scores >= 0.50).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred_default, labels=[0, 1]).ravel()
    far_default = float(fp / max(1, fp + tn))
    frr_default = float(fn / max(1, fn + tp))

    return {
        "threshold_at_eer": round(eer_threshold, 4),
        "far": round(float(far[eer_idx]), 4),
        "frr": round(float(frr[eer_idx]), 4),
        "eer": round(eer, 4),
        "far_at_0_50": round(far_default, 4),
        "frr_at_0_50": round(frr_default, 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(roc_auc, 4),
        "confusion_matrix": cm.tolist(),
        "_curve": (fpr, tpr, thresholds, far, frr),
    }


def _save_plots(output_dir: Path, results: dict[str, dict[str, Any]], scores_map: dict[str, tuple[np.ndarray, np.ndarray]]) -> None:
    plt.rcParams.update({
        "figure.facecolor": "#0f172a",
        "axes.facecolor": "#111827",
        "axes.edgecolor": "#334155",
        "axes.labelcolor": "#cbd5e1",
        "text.color": "#e2e8f0",
        "xtick.color": "#94a3b8",
        "ytick.color": "#94a3b8",
        "grid.color": "#1e293b",
    })
    palette = {
        "Isolation Forest": "#38bdf8",
        "One-Class SVM": "#f59e0b",
        "Ensemble (IF + SVM + Drift)": "#10b981",
    }

    # 1. ROC curve comparison
    fig, ax = plt.subplots(figsize=(6.8, 5.0), dpi=140)
    for name, m in results.items():
        fpr, tpr, _, _, _ = m["_curve"]
        ax.plot(fpr, tpr, lw=2.2, color=palette[name], label=f"{name} (AUC={m['roc_auc']:.3f})")
    ax.plot([0, 1], [0, 1], "--", color="#64748b", lw=1.1, label="Random")
    ax.set_xlabel("False Acceptance Rate (FAR)")
    ax.set_ylabel("True Reject Rate (1 - FRR)")
    ax.set_title("ROC Curve — Impostor Detection Comparison")
    ax.legend(loc="lower right", frameon=True, facecolor="#0f172a", edgecolor="#334155")
    ax.grid(True, alpha=0.6)
    fig.tight_layout()
    fig.savefig(output_dir / "roc_comparison.png")
    plt.close(fig)

    # 2. Confusion matrices (IF vs One-Class SVM)
    fig, axes = plt.subplots(1, 2, figsize=(8.8, 4.0), dpi=140)
    for ax, name in zip(axes, ["Isolation Forest", "One-Class SVM"]):
        cm = np.array(results[name]["confusion_matrix"])
        im = ax.imshow(cm, cmap="Blues")
        ax.set_xticks([0, 1], labels=["Genuine", "Impostor"])
        ax.set_yticks([0, 1], labels=["Genuine", "Impostor"])
        ax.set_xlabel("Predicted")
        ax.set_ylabel("Actual")
        ax.set_title(f"{name}\nEER={results[name]['eer']*100:.2f}%")
        thresh = cm.max() / 2.0
        for i in range(2):
            for j in range(2):
                ax.text(j, i, str(cm[i, j]), ha="center", va="center",
                        fontsize=12, fontweight="bold",
                        color="#0f172a" if cm[i, j] > thresh else "#e2e8f0")
    fig.tight_layout()
    fig.savefig(output_dir / "confusion_matrices.png")
    plt.close(fig)

    # 3. FAR / FRR vs threshold curve (Ensemble)
    fig, ax = plt.subplots(figsize=(6.8, 4.6), dpi=140)
    _, _, thresholds, far, frr = results["Ensemble (IF + SVM + Drift)"]["_curve"]
    valid = np.isfinite(thresholds)
    ax.plot(thresholds[valid], far[valid], lw=2.2, color="#f97316", label="FAR (False Accept)")
    ax.plot(thresholds[valid], frr[valid], lw=2.2, color="#38bdf8", label="FRR (False Reject)")
    eer_t = results["Ensemble (IF + SVM + Drift)"]["threshold_at_eer"]
    eer_v = results["Ensemble (IF + SVM + Drift)"]["eer"]
    ax.axvline(eer_t, color="#10b981", ls="--", lw=1.4, label=f"EER = {eer_v*100:.2f}% @ {eer_t:.2f}")
    ax.set_xlabel("Anomaly Score Threshold")
    ax.set_ylabel("Error Rate")
    ax.set_title("FAR vs FRR Trade-off (Ensemble Model)")
    ax.legend(frameon=True, facecolor="#0f172a", edgecolor="#334155")
    ax.grid(True, alpha=0.6)
    fig.tight_layout()
    fig.savefig(output_dir / "far_frr_eer.png")
    plt.close(fig)

    # 4. Score distribution histogram
    fig, axes = plt.subplots(1, 2, figsize=(9.2, 4.0), dpi=140, sharey=True)
    for ax, name in zip(axes, ["Isolation Forest", "One-Class SVM"]):
        y_true, scores = scores_map[name]
        ax.hist(scores[y_true == 0], bins=22, alpha=0.72, color="#10b981", label="Genuine")
        ax.hist(scores[y_true == 1], bins=22, alpha=0.72, color="#ef4444", label="Impostor")
        ax.set_title(f"{name} Anomaly Scores")
        ax.set_xlabel("Calibrated Anomaly Score")
        ax.grid(True, alpha=0.45)
        ax.legend(frameon=True, facecolor="#0f172a", edgecolor="#334155")
    axes[0].set_ylabel("Sample Count")
    fig.tight_layout()
    fig.savefig(output_dir / "score_distributions.png")
    plt.close(fig)


def load_session_split_csv(csv_path: Path | str, min_sessions_per_user: int = 2) -> dict[str, dict[str, np.ndarray]]:
    """Load real multi-session user data from CSV without session leakage.

    Required columns: user_id, session_id, plus all 16 FEATURE_NAMES columns.
    All earlier sessions per user form the enrollment split; the latest held-out
    session(s) form the genuine test split (and cross-user impostor pool).
    """
    by_user_session: dict[str, dict[str, list[np.ndarray]]] = defaultdict(lambda: defaultdict(list))
    with open(csv_path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        required = {"user_id", "session_id", *FEATURE_NAMES}
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"CSV missing required columns: {sorted(missing)}")
        for row in reader:
            uid = row["user_id"].strip()
            sid = row["session_id"].strip()
            vec = np.array([float(row[f]) for f in FEATURE_NAMES], dtype=np.float64)
            by_user_session[uid][sid].append(_clip_features(vec))

    dataset: dict[str, dict[str, np.ndarray]] = {}
    for uid, sessions in by_user_session.items():
        session_ids = sorted(sessions.keys())
        if len(session_ids) < min_sessions_per_user:
            continue
        split_at = max(1, int(len(session_ids) * 0.6))
        enroll_rows = [v for sid in session_ids[:split_at] for v in sessions[sid]]
        test_rows = [v for sid in session_ids[split_at:] for v in sessions[sid]]
        if len(enroll_rows) >= 5 and len(test_rows) >= 1:
            dataset[uid] = {"enroll": np.vstack(enroll_rows), "genuine": np.vstack(test_rows)}

    if len(dataset) < 2:
        raise ValueError(
            "Real-data evaluation requires at least 2 users with >=2 distinct sessions "
            "and >=5 enrollment windows per user."
        )
    return dataset


def run_evaluation(
    output_dir: Path | str,
    seed: int = 42,
    csv_path: Path | str | None = None,
) -> dict[str, Any]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    if csv_path:
        dataset: dict[Any, dict[str, np.ndarray]] = load_session_split_csv(csv_path)
        source_label = f"Real multi-session CSV ({Path(csv_path).name}, session-split)"
    else:
        dataset = generate_benchmark_dataset(seed=seed)
        source_label = "SYNTHETIC benchmark (demo/CI only — NOT real-world accuracy; seed=42)"

    y_true_list: list[int] = []
    if_scores: list[float] = []
    svm_scores: list[float] = []
    ens_scores: list[float] = []

    rng = np.random.default_rng(seed + 100)
    user_ids = list(dataset.keys())

    for uid in user_ids:
        bundle = fit_bundle(dataset[uid]["enroll"], version=1)
        genuine_rows = dataset[uid]["genuine"]

        # Genuine test attempts
        for vec in genuine_rows:
            res = score_vector(bundle, vec)
            y_true_list.append(0)
            if_scores.append(res["iforest_anomaly"])
            svm_scores.append(res["ocsvm_anomaly"])
            ens_scores.append(res["risk_score"] / 100.0)

        # Cross-user impostor attempts (balanced with genuine count per user)
        other_ids = [oid for oid in user_ids if oid != uid]
        for _ in range(len(genuine_rows)):
            imp_uid = other_ids[int(rng.integers(0, len(other_ids)))]
            imp_pool = dataset[imp_uid]["genuine"]
            vec = imp_pool[int(rng.integers(0, len(imp_pool)))]
            res = score_vector(bundle, vec)
            y_true_list.append(1)
            if_scores.append(res["iforest_anomaly"])
            svm_scores.append(res["ocsvm_anomaly"])
            ens_scores.append(res["risk_score"] / 100.0)

    y_true = np.array(y_true_list, dtype=int)
    raw_results = {
        "Isolation Forest": _compute_metrics(y_true, np.array(if_scores)),
        "One-Class SVM": _compute_metrics(y_true, np.array(svm_scores)),
        "Ensemble (IF + SVM + Drift)": _compute_metrics(y_true, np.array(ens_scores)),
    }

    _save_plots(out, raw_results, {
        "Isolation Forest": (y_true, np.array(if_scores)),
        "One-Class SVM": (y_true, np.array(svm_scores)),
    })

    clean_models = {
        name: {k: v for k, v in vals.items() if not k.startswith("_")}
        for name, vals in raw_results.items()
    }

    summary = {
        "dataset": {
            "source": source_label,
            "is_synthetic": csv_path is None,
            "users": len(user_ids),
            "genuine_tests": int(np.sum(y_true == 0)),
            "impostor_tests": int(np.sum(y_true == 1)),
            "features": FEATURE_NAMES,
        },
        "models": clean_models,
        "plots": [
            "roc_comparison.png",
            "confusion_matrices.png",
            "far_frr_eer.png",
            "score_distributions.png",
        ],
    }

    (out / "evaluation_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary
