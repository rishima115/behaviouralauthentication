"""Per-user behavioural ML models: Isolation Forest + One-Class SVM.

Security note: Trained models are intentionally NOT serialized with pickle.
Enrollment feature vectors are stored encrypted with AES-256-GCM in SQLite and
models are fitted deterministically and cached in memory keyed by
(user_id, model_version).
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from threading import Lock
from typing import Any

import numpy as np
from django.conf import settings
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler
from sklearn.svm import OneClassSVM

from .crypto import build_sample_aad, decrypt_json
from .security import FEATURE_NAMES


@dataclass
class UserModelBundle:
    scaler: RobustScaler
    iforest: IsolationForest
    ocsvm: OneClassSVM
    center: np.ndarray
    spread: np.ndarray
    sample_count: int
    version: int


_MODEL_CACHE: dict[int, UserModelBundle] = {}
_CACHE_LOCK = Lock()


def vectorize(features: dict[str, float]) -> np.ndarray:
    return np.array([float(features[name]) for name in FEATURE_NAMES], dtype=np.float64)


def fit_bundle(matrix: np.ndarray, version: int = 1) -> UserModelBundle:
    """Fit RobustScaler + IsolationForest + OneClassSVM on a user's genuine samples."""
    scaler = RobustScaler()
    scaled = scaler.fit_transform(matrix)

    # Guard against zero-variance features during small enrollment windows.
    center = np.median(matrix, axis=0)
    spread = np.std(matrix, axis=0)
    spread = np.where(spread < 1e-3, 1.0, spread)

    iforest = IsolationForest(
        n_estimators=150,
        contamination=0.05,
        max_samples="auto",
        random_state=42,
    )
    iforest.fit(scaled)

    # nu=0.08 gives sensible sensitivity for small per-user enrollment sets.
    ocsvm = OneClassSVM(kernel="rbf", gamma="scale", nu=0.08)
    ocsvm.fit(scaled)

    return UserModelBundle(
        scaler=scaler,
        iforest=iforest,
        ocsvm=ocsvm,
        center=center,
        spread=spread,
        sample_count=int(matrix.shape[0]),
        version=version,
    )


def _sigmoid(x: float) -> float:
    x = max(-20.0, min(20.0, x))
    return 1.0 / (1.0 + math.exp(-x))


def score_vector(bundle: UserModelBundle, vector: np.ndarray, context_boost: float = 0.0) -> dict[str, Any]:
    """Return calibrated anomaly scores [0, 1], combined risk [0, 100], and policy decision."""
    scaled = bundle.scaler.transform(vector.reshape(1, -1))

    # Higher raw score = more normal. Invert and calibrate cleanly into [0, 1].
    if_raw = float(bundle.iforest.decision_function(scaled)[0])
    svm_raw = float(bundle.ocsvm.decision_function(scaled)[0])

    if_anomaly = _sigmoid(-10.0 * (if_raw - 0.02))
    svm_anomaly = _sigmoid(-6.0 * (svm_raw - 0.05))

    # Feature-wise robust z-score drift catches extreme single-feature spoofing.
    z_scores = np.abs((vector - bundle.center) / bundle.spread)
    mean_z = float(np.mean(np.clip(z_scores, 0.0, 8.0)))
    drift_anomaly = min(1.0, max(0.0, (mean_z - 1.2) / 3.5))

    combined_anomaly = (0.42 * if_anomaly) + (0.38 * svm_anomaly) + (0.20 * drift_anomaly)
    risk_score = min(100.0, max(0.0, (combined_anomaly * 100.0) + context_boost))

    mfa_threshold = float(getattr(settings, "RISK_MFA_THRESHOLD", 45.0))
    terminate_threshold = float(getattr(settings, "RISK_TERMINATE_THRESHOLD", 75.0))

    if risk_score >= terminate_threshold:
        decision = "block"
    elif risk_score >= mfa_threshold:
        decision = "mfa_challenge"
    else:
        decision = "allow"

    # Identify top 3 deviating features for explainable alerts.
    top_indices = np.argsort(z_scores)[::-1][:3]
    deviations = [
        {"feature": FEATURE_NAMES[i], "z_score": round(float(z_scores[i]), 2)}
        for i in top_indices
        if z_scores[i] >= 1.8
    ]

    return {
        "iforest_anomaly": round(if_anomaly, 4),
        "ocsvm_anomaly": round(svm_anomaly, 4),
        "drift_anomaly": round(drift_anomaly, 4),
        "risk_score": round(risk_score, 2),
        "decision": decision,
        "top_deviations": deviations,
        "iforest_raw": round(if_raw, 4),
        "ocsvm_raw": round(svm_raw, 4),
    }


def invalidate_user_model(user_id: int) -> None:
    with _CACHE_LOCK:
        _MODEL_CACHE.pop(user_id, None)


def get_or_train_user_bundle(user) -> UserModelBundle | None:
    """Decrypt a user's enrollment samples and return their cached dual-model bundle."""
    from .models import BehavioralSample

    profile = user.profile
    with _CACHE_LOCK:
        cached = _MODEL_CACHE.get(user.pk)
        if cached and cached.version == profile.model_version and profile.is_enrolled:
            return cached

    samples = BehavioralSample.objects.filter(user=user, mode="enroll").order_by("created_at")
    min_samples = int(getattr(settings, "MIN_ENROLLMENT_SAMPLES", 5))
    if samples.count() < min_samples:
        return None

    rows = []
    for sample in samples:
        aad_context = build_sample_aad(user.pk, sample.record_uuid, sample.mode)
        features = decrypt_json(sample.encrypted_features, context=aad_context)
        rows.append(vectorize(features))

    matrix = np.vstack(rows)
    bundle = fit_bundle(matrix, version=profile.model_version)
    with _CACHE_LOCK:
        _MODEL_CACHE[user.pk] = bundle
    return bundle


def evaluate_user_sample(user, features: dict[str, float], context_boost: float = 0.0) -> dict[str, Any]:
    bundle = get_or_train_user_bundle(user)
    if bundle is None:
        return {
            "enrolled": False,
            "iforest_anomaly": None,
            "ocsvm_anomaly": None,
            "drift_anomaly": None,
            "risk_score": 0.0,
            "decision": "not_enrolled",
            "top_deviations": [],
        }
    result = score_vector(bundle, vectorize(features), context_boost=context_boost)
    result["enrolled"] = True
    result["sample_count"] = bundle.sample_count
    return result
