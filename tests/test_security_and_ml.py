"""Unit, integration, ML, cryptography, and API security tests."""

from __future__ import annotations

import csv
import json
import os
import secrets
import time
import uuid
from pathlib import Path

os.environ.setdefault("DJANGO_DEBUG", "true")
os.environ.setdefault("DJANGO_TEST_MODE", "1")

import numpy as np
import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.management import call_command
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from biometric.crypto import DecryptionError, build_sample_aad, decrypt_bytes, decrypt_json, encrypt_bytes, encrypt_json
from biometric.evaluate_models import generate_benchmark_dataset, run_evaluation
from biometric.mfa import current_totp_code, generate_totp_secret, verify_totp_code
from biometric.ml_engine import evaluate_user_sample, fit_bundle, invalidate_user_model, score_vector
from biometric.models import AuthSession, BehavioralSample, LoginAttempt, MFAChallenge, SecurityEvent, UserProfile
from biometric.security import (
    FEATURE_NAMES,
    ValidationError,
    compute_payload_signature,
    neutralize_csv_cell,
    safe_resolve_under,
    sanitize_filename_stem,
    validate_behaviour_payload,
)

User = get_user_model()


def _sample_features(seed: int = 1) -> dict[str, float]:
    rng = np.random.default_rng(seed)
    return {
        "cpm": round(float(rng.uniform(180, 260)), 2),
        "error_rate": round(float(rng.uniform(0.02, 0.08)), 4),
        "dwell_avg": round(float(rng.uniform(85, 110)), 2),
        "dwell_std": round(float(rng.uniform(18, 28)), 2),
        "dwell_median": round(float(rng.uniform(82, 108)), 2),
        "flight_avg": round(float(rng.uniform(120, 160)), 2),
        "flight_std": round(float(rng.uniform(30, 50)), 2),
        "flight_median": round(float(rng.uniform(115, 155)), 2),
        "dd_avg": round(float(rng.uniform(210, 270)), 2),
        "rhythm_cv": round(float(rng.uniform(0.22, 0.35)), 4),
        "click_dwell_avg": round(float(rng.uniform(80, 120)), 2),
        "click_interval_avg": round(float(rng.uniform(800, 1300)), 2),
        "double_click_count": 1.0,
        "mouse_velocity_avg": round(float(rng.uniform(450, 620)), 2),
        "mouse_velocity_std": round(float(rng.uniform(160, 240)), 2),
        "mouse_straightness": round(float(rng.uniform(0.65, 0.85)), 4),
    }


def _signed_payload(secret: str, features: dict[str, float], ts_ms: int | None = None, nonce: str | None = None) -> dict:
    ts = ts_ms if ts_ms is not None else int(time.time() * 1000)
    nc = nonce if nonce is not None else secrets.token_hex(16)
    sig = compute_payload_signature(secret, features, ts, nc)
    return {
        "features": features,
        "window_ms": 15000,
        "key_events": 40,
        "mouse_events": 80,
        "timestamp": ts,
        "nonce": nc,
        "signature": sig,
    }


@pytest.fixture(autouse=True)
def clear_rate_cache():
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def user_factory(db):
    def create(username: str, role: str = "user", password: str = "StrongPass#2026"):
        user = User.objects.create_user(
            username=username,
            email=f"{username}@test.local",
            password=password,
            is_superuser=(role == "admin"),
        )
        UserProfile.objects.create(user=user, role=role)
        return user
    return create


# --- Cryptography & Data Protection ---

def test_aes_gcm_roundtrip_and_aad_binding():
    rec_a = uuid.uuid4()
    rec_b = uuid.uuid4()
    raw = b'{"dwell_avg":95.2}'
    aad_a = build_sample_aad(1, rec_a, "enroll")
    c1 = encrypt_bytes(raw, context=aad_a)
    c2 = encrypt_bytes(raw, context=aad_a)
    assert c1.startswith("v1:")
    assert c1 != c2  # Random 96-bit nonce guarantees semantic security
    assert decrypt_bytes(c1, context=aad_a) == raw

    with pytest.raises(DecryptionError):
        decrypt_bytes(c1, context=build_sample_aad(2, rec_a, "enroll"))  # Cross-user swap blocked
    with pytest.raises(DecryptionError):
        decrypt_bytes(c1, context=build_sample_aad(1, rec_b, "enroll"))  # Same-user cross-record swap blocked
    with pytest.raises(DecryptionError):
        decrypt_bytes(c1, context=build_sample_aad(1, rec_a, "continuous"))  # Mode swap blocked


def test_aes_gcm_detects_tampering():
    env = encrypt_json({"cpm": 210.0}, context="sample:user:9")
    prefix, nonce_b64, ct_b64 = env.split(":")
    tampered = ct_b64[:-2] + ("AA" if not ct_b64.endswith("AA") else "BB")
    with pytest.raises(DecryptionError):
        decrypt_json(f"{prefix}:{nonce_b64}:{tampered}", context="sample:user:9")


def test_forbidden_raw_keystrokes_rejected():
    payload = {"features": _sample_features(), "password": "MySecretPassword!"}
    with pytest.raises(ValidationError, match="not permitted"):
        validate_behaviour_payload(payload)

    bad_feat = _sample_features()
    bad_feat["raw_keys"] = 12.0  # type: ignore[assignment]
    with pytest.raises(ValidationError):
        validate_behaviour_payload({"features": bad_feat})


def test_path_traversal_and_csv_injection_defenses(tmp_path: Path):
    assert sanitize_filename_stem("../../etc/passwd") == "passwd"
    assert sanitize_filename_stem("user1; rm -rf /") == "user1rm-rf"
    with pytest.raises(ValidationError):
        safe_resolve_under(tmp_path, "../secret.txt")
    with pytest.raises(ValidationError):
        safe_resolve_under(tmp_path, "sub/file.csv")
    assert neutralize_csv_cell("=CMD|' /C calc'!A0").startswith("'")
    assert neutralize_csv_cell("+SUM(A1:A2)").startswith("'")
    assert neutralize_csv_cell("normal_text") == "normal_text"


# --- TOTP MFA ---

def test_totp_generation_and_verification():
    secret = generate_totp_secret()
    code = current_totp_code(secret)
    assert len(code) == 6
    assert verify_totp_code(secret, code)
    assert not verify_totp_code(secret, "000000" if code != "000000" else "999999")


# --- Auth, RBAC, Brute-Force & CSRF ---

@pytest.mark.django_db
def test_rbac_dashboard_access(user_factory):
    alice = user_factory("alice", role="user")
    analyst = user_factory("analyst", role="analyst")
    admin = user_factory("admin", role="admin")

    c = Client()
    assert c.get(reverse("dashboard")).status_code == 302  # Unauthenticated redirected

    c.force_login(alice)
    assert c.get(reverse("dashboard")).status_code == 403

    c.force_login(analyst)
    assert c.get(reverse("dashboard")).status_code == 200

    c.force_login(admin)
    assert c.get(reverse("dashboard")).status_code == 200


@pytest.mark.django_db
def test_csrf_enforced_on_api_endpoints(user_factory):
    user = user_factory("csrfuser")
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    resp = client.post(
        reverse("api_enroll"),
        data=json.dumps({"features": _sample_features()}),
        content_type="application/json",
    )
    assert resp.status_code == 403


@pytest.mark.django_db
def test_bruteforce_lockout(user_factory):
    user_factory("victim", password="CorrectPassword#99")
    client = Client()
    for _ in range(5):
        client.post(reverse("login"), {"username": "victim", "password": "wrong"})

    # 6th attempt even with correct password must be locked out (429)
    resp = client.post(reverse("login"), {"username": "victim", "password": "CorrectPassword#99"})
    assert resp.status_code == 429
    assert SecurityEvent.objects.filter(event_type="brute_force").exists()


@pytest.mark.django_db
def test_ml_plot_blocks_path_traversal(user_factory):
    analyst = user_factory("soc1", role="analyst")
    client = Client()
    client.force_login(analyst)
    assert client.get("/dashboard/plots/settings.py").status_code == 404
    assert client.get("/dashboard/plots/..%2Fdb.sqlite3").status_code == 404


# --- Replay, Tampering, Continuous Auth & Data Erasure ---

@pytest.mark.django_db
def test_enrollment_replay_and_tampering_protection(user_factory):
    user = user_factory("bob")
    client = Client()
    client.force_login(user)
    # Trigger signing secret issuance in session
    client.get(reverse("enroll"))
    secret = client.session["api_signing_secret"]

    feats = _sample_features(10)
    payload = _signed_payload(secret, feats)
    r1 = client.post(reverse("api_enroll"), data=json.dumps(payload), content_type="application/json")
    assert r1.status_code == 200

    # Replaying identical payload must fail (duplicate nonce)
    r_replay = client.post(reverse("api_enroll"), data=json.dumps(payload), content_type="application/json")
    assert r_replay.status_code == 403
    assert SecurityEvent.objects.filter(event_type="replay_attack").exists()

    # Stale timestamp must fail
    old_ts = int((time.time() - 300) * 1000)
    r_stale = client.post(
        reverse("api_enroll"),
        data=json.dumps(_signed_payload(secret, feats, ts_ms=old_ts)),
        content_type="application/json",
    )
    assert r_stale.status_code == 403

    # Tampering a feature after signing must fail HMAC verification
    tampered = _signed_payload(secret, _sample_features(11))
    tampered["features"]["cpm"] = 999.0
    r_tamper = client.post(reverse("api_enroll"), data=json.dumps(tampered), content_type="application/json")
    assert r_tamper.status_code == 403
    assert SecurityEvent.objects.filter(event_type="tampering").exists()

    # Verify stored DB payload is encrypted (no plaintext feature names)
    sample = BehavioralSample.objects.get(user=user)
    assert sample.encrypted_features.startswith("v1:")
    assert "dwell_avg" not in sample.encrypted_features


@pytest.mark.django_db
def test_continuous_auth_and_impersonation_detection(user_factory):
    user = user_factory("carol")
    client = Client()
    client.force_login(user)
    client.get(reverse("enroll"))
    secret = client.session["api_signing_secret"]

    # Enroll 6 consistent samples
    for i in range(6):
        resp = client.post(
            reverse("api_enroll"),
            data=json.dumps(_signed_payload(secret, _sample_features(100 + i))),
            content_type="application/json",
        )
        assert resp.status_code == 200
    assert resp.json()["is_enrolled"] is True

    # Normal sample passes
    r_ok = client.post(
        reverse("api_verify"),
        data=json.dumps(_signed_payload(secret, _sample_features(106))),
        content_type="application/json",
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["risk_score"] < 75.0

    # Extreme spoofed vector triggers block & terminates session
    spoof = {name: 1.0 for name in FEATURE_NAMES}
    spoof.update({"cpm": 980.0, "dwell_avg": 850.0, "flight_avg": 1900.0, "mouse_velocity_avg": 5200.0, "rhythm_cv": 3.8})
    r_block = client.post(
        reverse("api_verify"),
        data=json.dumps(_signed_payload(secret, spoof)),
        content_type="application/json",
    )
    assert r_block.status_code == 401
    assert r_block.json()["decision"] == "block"
    assert SecurityEvent.objects.filter(event_type="session_terminated").exists()


@pytest.mark.django_db
def test_data_retention_and_user_erasure(user_factory):
    user = user_factory("dave")
    old_uuid = uuid.uuid4()
    old_sample = BehavioralSample.objects.create(
        record_uuid=old_uuid,
        user=user,
        mode="continuous",
        encrypted_features=encrypt_json(_sample_features(), context=build_sample_aad(user.pk, old_uuid, "continuous")),
    )
    BehavioralSample.objects.filter(pk=old_sample.pk).update(created_at=timezone.now() - timezone.timedelta(days=120))
    call_command("purge_expired_data", days=90)
    assert not BehavioralSample.objects.filter(pk=old_sample.pk).exists()

    enr_uuid = uuid.uuid4()
    BehavioralSample.objects.create(
        record_uuid=enr_uuid,
        user=user,
        mode="enroll",
        encrypted_features=encrypt_json(_sample_features(), context=build_sample_aad(user.pk, enr_uuid, "enroll")),
    )
    c = Client()
    c.force_login(user)
    c.post(reverse("delete_my_biometrics"))
    assert BehavioralSample.objects.filter(user=user).count() == 0
    invalidate_user_model(user.pk)


@pytest.mark.django_db
def test_safe_csv_json_xlsx_exports(user_factory):
    user = user_factory("exporter")
    rec_uuid = uuid.uuid4()
    BehavioralSample.objects.create(
        record_uuid=rec_uuid,
        user=user,
        mode="enroll",
        encrypted_features=encrypt_json(_sample_features(), context=build_sample_aad(user.pk, rec_uuid, "enroll")),
        risk_score=12.3,
        decision="enrolled",
    )
    c = Client()
    c.force_login(user)
    assert c.get(reverse("export_data", args=["csv"])).status_code == 200
    assert c.get(reverse("export_data", args=["json"])).status_code == 200
    assert c.get(reverse("export_data", args=["xlsx"])).status_code == 200
    assert c.get(reverse("export_data", args=["pdf"])).status_code == 400


# --- ML Evaluation Metrics ---

def test_ml_evaluation_outputs_valid_metrics(tmp_path: Path):
    summary = run_evaluation(tmp_path, seed=42)
    assert summary["dataset"]["is_synthetic"] is True
    for model_name in ["Isolation Forest", "One-Class SVM", "Ensemble (IF + SVM + Drift)"]:
        m = summary["models"][model_name]
        assert 0.0 <= m["far"] <= 1.0
        assert 0.0 <= m["frr"] <= 1.0
        assert 0.0 <= m["eer"] <= 0.35
        assert m["roc_auc"] >= 0.75
    for plot in summary["plots"]:
        assert (tmp_path / plot).is_file()


def test_real_multisession_csv_evaluation(tmp_path: Path):
    csv_file = tmp_path / "sessions.csv"
    out_dir = tmp_path / "eval_out"
    ds = generate_benchmark_dataset(n_users=3, enroll_per_user=12, genuine_test_per_user=6, seed=123)
    with open(csv_file, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["user_id", "session_id", *FEATURE_NAMES])
        for uid, splits in ds.items():
            for idx, row in enumerate(splits["enroll"]):
                writer.writerow([f"u{uid}", "s1" if idx < 6 else "s2", *[round(float(x), 4) for x in row]])
            for row in splits["genuine"]:
                writer.writerow([f"u{uid}", "s3", *[round(float(x), 4) for x in row]])

    summary = run_evaluation(out_dir, csv_path=csv_file)
    assert summary["dataset"]["is_synthetic"] is False
    assert summary["dataset"]["users"] == 3
    # 3 sessions per user: split_at=1 -> s1 enroll (6), s2+s3 held out for test (12 * 3 = 36)
    assert summary["dataset"]["genuine_tests"] == 36
    assert summary["dataset"]["impostor_tests"] == 36
