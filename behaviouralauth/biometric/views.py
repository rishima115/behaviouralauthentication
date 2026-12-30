"""Core views for auth, encrypted behavioural APIs, MFA, dashboard, and safe exports."""

from __future__ import annotations

import csv
import io
import json
import secrets
import uuid
from pathlib import Path

import openpyxl
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, get_user_model, login, logout
from django.contrib.auth.decorators import login_required
from django.db.models import Avg, Count
from django.http import FileResponse, Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from .crypto import build_sample_aad, decrypt_bytes, decrypt_json, encrypt_bytes, encrypt_json
from .evaluate_models import generate_benchmark_dataset
from .firebase_sync import push_encrypted_sample
from .forms import LoginForm, RegisterForm, TOTPVerifyForm
from .mfa import build_provisioning_uri, generate_totp_secret, qr_data_uri, verify_totp_code
from .ml_engine import evaluate_user_sample, invalidate_user_model
from .models import (
    AuthSession,
    BehavioralSample,
    LoginAttempt,
    MFAChallenge,
    SecurityEvent,
    UserProfile,
)
from .security import (
    FEATURE_NAMES,
    ValidationError,
    check_rate_limit,
    client_fingerprint,
    get_client_ip,
    get_user_role,
    neutralize_csv_cell,
    rate_limit,
    role_required,
    sanitize_filename_stem,
    validate_behaviour_payload,
    verify_replay_and_signature,
)

User = get_user_model()


def _ensure_signing_secret(request) -> str:
    secret = request.session.get("api_signing_secret")
    if not secret:
        secret = secrets.token_hex(32)
        request.session["api_signing_secret"] = secret
    return secret


def _is_bruteforce_locked(username: str, ip: str) -> tuple[bool, str]:
    cutoff = timezone.now() - timezone.timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)
    max_attempts = settings.MAX_FAILED_LOGIN_ATTEMPTS
    recent_user = LoginAttempt.objects.filter(
        username_submitted__iexact=username, success=False, created_at__gte=cutoff
    ).count()
    recent_ip = LoginAttempt.objects.filter(
        ip_address=ip, success=False, created_at__gte=cutoff
    ).count()
    if recent_user >= max_attempts or recent_ip >= (max_attempts * 2):
        return True, f"Account/IP temporarily locked for {settings.LOGIN_LOCKOUT_MINUTES} minutes after repeated failures."
    return False, ""


def _create_auth_session(request, user) -> AuthSession:
    if not request.session.session_key:
        request.session.create()
    sk = request.session.session_key
    ua = request.META.get("HTTP_USER_AGENT", "")[:120]
    auth_session, _ = AuthSession.objects.update_or_create(
        session_key=sk,
        defaults={
            "user": user,
            "ip_address": get_client_ip(request),
            "user_agent_hash": client_fingerprint(request),
            "user_agent_short": ua,
            "current_risk_score": 0.0,
            "max_risk_score": 0.0,
            "is_suspicious": False,
            "is_active": True,
            "terminated_reason": "",
        },
    )
    return auth_session


def _load_evaluation_summary() -> dict | None:
    summary_path = Path(settings.ML_ARTIFACTS_DIR) / "evaluation_summary.json"
    if not summary_path.is_file():
        return None
    try:
        return json.loads(summary_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def csrf_failure(request, reason=""):
    if request.path.startswith("/api/"):
        return JsonResponse(
            {"status": "error", "message": "CSRF verification failed. Refresh and try again."},
            status=403,
        )
    return HttpResponse("403 Forbidden: CSRF verification failed.", status=403)


@require_GET
def health_check(request):
    return JsonResponse({"status": "ok", "service": "behavioural-auth"})


@require_GET
def home(request):
    if request.user.is_authenticated:
        return redirect("workspace")
    return redirect("login")


def register_view(request):
    if request.user.is_authenticated:
        return redirect("workspace")

    form = RegisterForm(request.POST or None)
    if request.method == "POST":
        ip = get_client_ip(request)
        if not check_rate_limit("register", ip, limit=10, window_seconds=300):
            messages.error(request, "Too many registration attempts. Please try again later.")
            return render(request, "register.html", {"form": form}, status=429)

        if form.is_valid():
            user = User.objects.create_user(
                username=form.cleaned_data["username"],
                email=form.cleaned_data["email"],
                password=form.cleaned_data["password"],
            )
            UserProfile.objects.create(user=user, role="user")
            login(request, user)
            request.session.cycle_key()
            _ensure_signing_secret(request)
            _create_auth_session(request, user)
            SecurityEvent.objects.create(
                user=user,
                event_type="user_registered",
                severity="low",
                ip_address=ip,
                details="New account registered with standard 'user' role.",
            )
            messages.success(request, "Account created. Complete behavioural enrollment to activate continuous auth.")
            return redirect("enroll")

    return render(request, "register.html", {"form": form})


def login_view(request):
    if request.user.is_authenticated:
        return redirect("workspace")

    form = LoginForm(request.POST or None)
    if request.method == "POST":
        ip = get_client_ip(request)
        if not check_rate_limit("login", ip, limit=20, window_seconds=60):
            messages.error(request, "Too many login requests. Please wait a minute.")
            return render(request, "login.html", {"form": form}, status=429)

        if form.is_valid():
            username = form.cleaned_data["username"].strip()
            password = form.cleaned_data["password"]

            locked, lock_msg = _is_bruteforce_locked(username, ip)
            if locked:
                LoginAttempt.objects.create(
                    username_submitted=username,
                    ip_address=ip,
                    success=False,
                    reason="Locked out (brute-force protection)",
                )
                SecurityEvent.objects.create(
                    event_type="brute_force",
                    severity="high",
                    ip_address=ip,
                    details=f"Blocked login for '{username}' during lockout window.",
                )
                messages.error(request, lock_msg)
                return render(request, "login.html", {"form": form}, status=429)

            user = authenticate(request, username=username, password=password)
            if user is None:
                LoginAttempt.objects.create(
                    username_submitted=username,
                    ip_address=ip,
                    success=False,
                    reason="Invalid credentials",
                )
                messages.error(request, "Invalid username or password.")
                return render(request, "login.html", {"form": form}, status=401)

            profile, _ = UserProfile.objects.get_or_create(user=user, defaults={"role": "user"})
            if profile.is_locked:
                LoginAttempt.objects.create(
                    username_submitted=username,
                    user=user,
                    ip_address=ip,
                    success=False,
                    reason="Account locked by admin",
                )
                messages.error(request, "This account is temporarily locked. Contact an administrator.")
                return render(request, "login.html", {"form": form}, status=403)

            login(request, user)
            request.session.cycle_key()  # Mitigate session fixation
            _ensure_signing_secret(request)
            auth_session = _create_auth_session(request, user)

            # Optional inline behavioural telemetry captured on login page
            risk_score = None
            raw_bio = request.POST.get("behaviour_json", "").strip()
            if raw_bio and profile.is_enrolled:
                try:
                    parsed = json.loads(raw_bio)
                    features, meta = validate_behaviour_payload(parsed)
                    res = evaluate_user_sample(user, features)
                    risk_score = res["risk_score"]
                    record_uuid = uuid.uuid4()
                    aad = build_sample_aad(user.pk, record_uuid, "login")
                    BehavioralSample.objects.create(
                        record_uuid=record_uuid,
                        user=user,
                        mode="login",
                        encrypted_features=encrypt_json(features, context=aad),
                        window_ms=meta["window_ms"],
                        key_events=meta["key_events"],
                        mouse_events=meta["mouse_events"],
                        iforest_anomaly_score=res["iforest_anomaly"],
                        ocsvm_anomaly_score=res["ocsvm_anomaly"],
                        risk_score=risk_score,
                        decision=res["decision"],
                    )
                    auth_session.current_risk_score = risk_score
                    auth_session.max_risk_score = max(auth_session.max_risk_score, risk_score)
                    if res["decision"] in {"mfa_challenge", "block"}:
                        auth_session.is_suspicious = True
                        MFAChallenge.objects.create(
                            user=user,
                            session_key=auth_session.session_key,
                            trigger_reason=f"Suspicious login behaviour (risk={risk_score:.1f}).",
                            risk_score=risk_score,
                            status="pending",
                        )
                        request.session["mfa_required"] = True
                        request.session["mfa_passed"] = False
                        SecurityEvent.objects.create(
                            user=user,
                            event_type="anomaly_detected",
                            severity="high",
                            ip_address=ip,
                            details=f"Login behaviour anomaly triggered MFA (risk={risk_score:.1f}).",
                        )
                    auth_session.save()
                except (json.JSONDecodeError, ValidationError):
                    SecurityEvent.objects.create(
                        user=user,
                        event_type="tampering",
                        severity="medium",
                        ip_address=ip,
                        details="Malformed behavioural payload submitted during login.",
                    )

            LoginAttempt.objects.create(
                username_submitted=username,
                user=user,
                ip_address=ip,
                success=True,
                risk_score=risk_score,
                reason="Authenticated",
            )

            if profile.mfa_enabled and not request.session.get("mfa_passed"):
                request.session["mfa_required"] = True
                request.session["mfa_passed"] = False
                return redirect("mfa_challenge")

            if request.session.get("mfa_required") and not request.session.get("mfa_passed"):
                return redirect("mfa_challenge")

            return redirect("workspace" if profile.is_enrolled else "enroll")

    return render(request, "login.html", {"form": form})


@require_POST
@login_required
def logout_view(request):
    sk = request.session.session_key
    if sk:
        AuthSession.objects.filter(session_key=sk, user=request.user).update(
            is_active=False, terminated_reason="User signed out"
        )
    logout(request)
    messages.info(request, "You have been signed out.")
    return redirect("login")


@login_required
def workspace_view(request):
    profile = request.user.profile
    signing_secret = _ensure_signing_secret(request)
    recent_samples = BehavioralSample.objects.filter(user=request.user)[:12]
    recent_events = SecurityEvent.objects.filter(user=request.user)[:8]
    active_session = AuthSession.objects.filter(session_key=request.session.session_key, user=request.user).first()
    return render(
        request,
        "workspace.html",
        {
            "profile": profile,
            "signing_secret": signing_secret,
            "active_session": active_session,
            "recent_samples": recent_samples,
            "recent_events": recent_events,
            "min_samples": settings.MIN_ENROLLMENT_SAMPLES,
            "window_ms": settings.BEHAVIOR_COLLECTION_WINDOW_MS,
            "mfa_threshold": settings.RISK_MFA_THRESHOLD,
            "terminate_threshold": settings.RISK_TERMINATE_THRESHOLD,
            "retention_days": settings.DATA_RETENTION_DAYS,
        },
    )


@login_required
def enroll_view(request):
    profile = request.user.profile
    signing_secret = _ensure_signing_secret(request)
    progress = min(100, int((profile.enrollment_samples_count / max(1, settings.MIN_ENROLLMENT_SAMPLES)) * 100))
    return render(
        request,
        "enroll.html",
        {
            "profile": profile,
            "signing_secret": signing_secret,
            "min_samples": settings.MIN_ENROLLMENT_SAMPLES,
            "progress_pct": progress,
            "window_ms": settings.BEHAVIOR_COLLECTION_WINDOW_MS,
        },
    )


@require_POST
@login_required
@rate_limit("api_enroll", limit=30, window_seconds=60)
def api_enroll_sample(request):
    """Store one encrypted enrollment window and retrain user's dual ML models."""
    if "application/json" not in (request.content_type or ""):
        return JsonResponse({"status": "error", "message": "Content-Type must be application/json."}, status=415)

    try:
        raw_data = json.loads(request.body.decode("utf-8"))
        features, meta = validate_behaviour_payload(raw_data)
    except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
        SecurityEvent.objects.create(
            user=request.user,
            event_type="tampering",
            severity="medium",
            ip_address=get_client_ip(request),
            details=f"Invalid enrollment payload: {exc}",
        )
        return JsonResponse({"status": "error", "message": str(exc)}, status=400)

    ok, err_msg, _ = verify_replay_and_signature(
        user=request.user,
        signing_secret=request.session.get("api_signing_secret", ""),
        features=features,
        timestamp=meta["timestamp"],
        nonce=meta["nonce"],
        signature=meta["signature"],
        ip_address=get_client_ip(request),
        require_signature=True,
    )
    if not ok:
        return JsonResponse({"status": "error", "message": err_msg}, status=403)

    record_uuid = uuid.uuid4()
    aad = build_sample_aad(request.user.pk, record_uuid, "enroll")
    cipher_envelope = encrypt_json(features, context=aad)

    BehavioralSample.objects.create(
        record_uuid=record_uuid,
        user=request.user,
        mode="enroll",
        encrypted_features=cipher_envelope,
        window_ms=meta["window_ms"],
        key_events=meta["key_events"],
        mouse_events=meta["mouse_events"],
        decision="enrolled",
    )
    push_encrypted_sample(request.user.pk, cipher_envelope)

    profile = request.user.profile
    count = BehavioralSample.objects.filter(user=request.user, mode="enroll").count()
    profile.enrollment_samples_count = count
    if count >= settings.MIN_ENROLLMENT_SAMPLES:
        profile.is_enrolled = True
        profile.model_version += 1
        profile.last_trained_at = timezone.now()
    profile.save()
    invalidate_user_model(request.user.pk)

    return JsonResponse({
        "status": "success",
        "enrollment_count": count,
        "min_required": settings.MIN_ENROLLMENT_SAMPLES,
        "is_enrolled": profile.is_enrolled,
        "model_version": profile.model_version,
    })


@require_POST
@login_required
@rate_limit("api_continuous", limit=40, window_seconds=60)
def api_continuous_verify(request):
    """Score a live behavioural window and trigger step-up MFA or termination."""
    if "application/json" not in (request.content_type or ""):
        return JsonResponse({"status": "error", "message": "Content-Type must be application/json."}, status=415)

    try:
        raw_data = json.loads(request.body.decode("utf-8"))
        features, meta = validate_behaviour_payload(raw_data)
    except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
        SecurityEvent.objects.create(
            user=request.user,
            event_type="tampering",
            severity="medium",
            ip_address=get_client_ip(request),
            details=f"Invalid continuous-auth payload: {exc}",
        )
        return JsonResponse({"status": "error", "message": str(exc)}, status=400)

    ip = get_client_ip(request)
    ok, err_msg, _ = verify_replay_and_signature(
        user=request.user,
        signing_secret=request.session.get("api_signing_secret", ""),
        features=features,
        timestamp=meta["timestamp"],
        nonce=meta["nonce"],
        signature=meta["signature"],
        ip_address=ip,
        require_signature=True,
    )
    if not ok:
        return JsonResponse({"status": "error", "message": err_msg}, status=403)

    auth_session = AuthSession.objects.filter(session_key=request.session.session_key, user=request.user).first()
    context_boost = 10.0 if (auth_session and auth_session.ip_address != ip) else 0.0
    result = evaluate_user_sample(request.user, features, context_boost=context_boost)

    if not result["enrolled"]:
        return JsonResponse({
            "status": "not_enrolled",
            "message": f"Collect at least {settings.MIN_ENROLLMENT_SAMPLES} enrollment samples first.",
            "decision": "not_enrolled",
        }, status=400)

    record_uuid = uuid.uuid4()
    aad = build_sample_aad(request.user.pk, record_uuid, "continuous")
    cipher_envelope = encrypt_json(features, context=aad)
    BehavioralSample.objects.create(
        record_uuid=record_uuid,
        user=request.user,
        mode="continuous",
        encrypted_features=cipher_envelope,
        window_ms=meta["window_ms"],
        key_events=meta["key_events"],
        mouse_events=meta["mouse_events"],
        iforest_anomaly_score=result["iforest_anomaly"],
        ocsvm_anomaly_score=result["ocsvm_anomaly"],
        risk_score=result["risk_score"],
        decision=result["decision"],
    )

    if auth_session:
        auth_session.current_risk_score = result["risk_score"]
        auth_session.max_risk_score = max(auth_session.max_risk_score, result["risk_score"])
        if result["decision"] in {"mfa_challenge", "block"}:
            auth_session.is_suspicious = True

    if result["decision"] == "block":
        SecurityEvent.objects.create(
            user=request.user,
            event_type="session_terminated",
            severity="critical",
            ip_address=ip,
            details=f"Session auto-terminated: risk={result['risk_score']} exceeded policy threshold.",
        )
        if auth_session:
            auth_session.is_active = False
            auth_session.terminated_reason = f"High behavioural anomaly risk ({result['risk_score']:.1f}/100)"
            auth_session.save()
        logout(request)
        return JsonResponse({
            "status": "terminated",
            "redirect": "/login/",
            **result,
        }, status=401)

    if result["decision"] == "mfa_challenge":
        MFAChallenge.objects.create(
            user=request.user,
            session_key=request.session.session_key or "",
            trigger_reason=f"Continuous auth risk score {result['risk_score']:.1f} exceeded MFA threshold.",
            risk_score=result["risk_score"],
            status="pending",
        )
        SecurityEvent.objects.create(
            user=request.user,
            event_type="anomaly_detected",
            severity="high",
            ip_address=ip,
            details=f"Step-up MFA triggered (risk={result['risk_score']:.1f}, deviations={result['top_deviations']}).",
        )
        request.session["mfa_required"] = True
        request.session["mfa_passed"] = False
        if auth_session:
            auth_session.save()
        return JsonResponse({
            "status": "mfa_required",
            "redirect": "/mfa/challenge/",
            **result,
        })

    if auth_session:
        auth_session.save()
    return JsonResponse({"status": "ok", **result})


@require_POST
@login_required
@rate_limit("api_impersonation", limit=15, window_seconds=60)
def api_impersonation_test(request):
    """Authorized self-test comparing a synthetic impostor profile against the user's model."""
    if not request.user.profile.is_enrolled:
        return JsonResponse({"status": "error", "message": "Enroll your behavioural profile first."}, status=400)

    dataset = generate_benchmark_dataset(n_users=4, enroll_per_user=1, genuine_test_per_user=3, seed=99)
    # Pick a deliberately distinct synthetic persona vector
    vec = dataset[2]["genuine"][0]
    impostor_features = {name: round(float(val), 4) for name, val in zip(FEATURE_NAMES, vec)}

    result = evaluate_user_sample(request.user, impostor_features)
    record_uuid = uuid.uuid4()
    BehavioralSample.objects.create(
        record_uuid=record_uuid,
        user=request.user,
        mode="impersonation_test",
        encrypted_features=encrypt_json(
            impostor_features,
            context=build_sample_aad(request.user.pk, record_uuid, "impersonation_test"),
        ),
        window_ms=15000,
        key_events=38,
        mouse_events=72,
        iforest_anomaly_score=result["iforest_anomaly"],
        ocsvm_anomaly_score=result["ocsvm_anomaly"],
        risk_score=result["risk_score"],
        decision=result["decision"],
    )
    SecurityEvent.objects.create(
        user=request.user,
        event_type="impersonation_test",
        severity="medium",
        ip_address=get_client_ip(request),
        details=f"Account impersonation test scored risk={result['risk_score']:.1f} ({result['decision']}).",
    )
    return JsonResponse({"status": "ok", "test_type": "impersonation_simulation", **result})


@login_required
def mfa_setup_view(request):
    profile = request.user.profile
    aad = f"totp:user:{request.user.pk}"
    form = TOTPVerifyForm(request.POST or None)

    if not profile.totp_secret_cipher:
        secret = generate_totp_secret()
        profile.totp_secret_cipher = encrypt_bytes(secret.encode("ascii"), context=aad)
        profile.save(update_fields=["totp_secret_cipher"])
    else:
        secret = decrypt_bytes(profile.totp_secret_cipher, context=aad).decode("ascii")

    if request.method == "POST" and form.is_valid():
        if verify_totp_code(secret, form.cleaned_data["code"]):
            profile.mfa_enabled = True
            profile.save(update_fields=["mfa_enabled"])
            request.session["mfa_required"] = False
            request.session["mfa_passed"] = True
            SecurityEvent.objects.create(
                user=request.user,
                event_type="mfa_enabled",
                severity="low",
                ip_address=get_client_ip(request),
                details="TOTP MFA verified and enabled.",
            )
            messages.success(request, "TOTP multi-factor authentication is now enabled.")
            return redirect("workspace")
        messages.error(request, "Invalid 6-digit code. Check your authenticator clock and retry.")

    uri = build_provisioning_uri(secret, request.user.username)
    return render(
        request,
        "mfa_setup.html",
        {"form": form, "qr_uri": qr_data_uri(uri), "secret_manual": secret, "mfa_enabled": profile.mfa_enabled},
    )


@login_required
def mfa_challenge_view(request):
    profile = request.user.profile
    if not request.session.get("mfa_required"):
        return redirect("workspace")

    challenge = MFAChallenge.objects.filter(
        user=request.user, status="pending"
    ).order_by("-created_at").first()

    form = TOTPVerifyForm(request.POST or None)
    if request.method == "POST":
        if not check_rate_limit("mfa_verify", f"u:{request.user.pk}", limit=8, window_seconds=300):
            messages.error(request, "Too many MFA attempts. Session terminated.")
            logout(request)
            return redirect("login")

        if form.is_valid():
            code = form.cleaned_data["code"]
            verified = False
            if profile.mfa_enabled and profile.totp_secret_cipher:
                aad = f"totp:user:{request.user.pk}"
                secret = decrypt_bytes(profile.totp_secret_cipher, context=aad).decode("ascii")
                verified = verify_totp_code(secret, code)
            else:
                # For users without TOTP configured yet, redirect to enrollment if suspicious.
                messages.warning(request, "Please configure TOTP MFA to complete step-up verification.")
                return redirect("mfa_setup")

            if challenge:
                challenge.attempts += 1

            if verified:
                if challenge:
                    challenge.status = "verified"
                    challenge.resolved_at = timezone.now()
                    challenge.save()
                request.session["mfa_required"] = False
                request.session["mfa_passed"] = True
                AuthSession.objects.filter(session_key=request.session.session_key, user=request.user).update(
                    mfa_verified=True, is_suspicious=False
                )
                SecurityEvent.objects.create(
                    user=request.user,
                    event_type="mfa_verified",
                    severity="low",
                    ip_address=get_client_ip(request),
                    details="Step-up TOTP MFA challenge passed.",
                )
                messages.success(request, "Step-up verification passed.")
                return redirect("workspace")

            if challenge and challenge.attempts >= 3:
                challenge.status = "failed"
                challenge.resolved_at = timezone.now()
                challenge.save()
                AuthSession.objects.filter(session_key=request.session.session_key, user=request.user).update(
                    is_active=False, is_suspicious=True, terminated_reason="Failed step-up MFA 3 times"
                )
                SecurityEvent.objects.create(
                    user=request.user,
                    event_type="mfa_failed",
                    severity="critical",
                    ip_address=get_client_ip(request),
                    details="Session terminated after 3 failed MFA attempts.",
                )
                logout(request)
                messages.error(request, "MFA failed too many times. Session terminated.")
                return redirect("login")

            if challenge:
                challenge.save()
            messages.error(request, "Incorrect verification code.")

    return render(request, "mfa_challenge.html", {"form": form, "challenge": challenge, "mfa_enabled": profile.mfa_enabled})


@require_POST
@login_required
def delete_my_biometrics(request):
    """Right-to-erasure endpoint deleting a user's encrypted biometric samples & profile model."""
    count, _ = BehavioralSample.objects.filter(user=request.user).delete()
    profile = request.user.profile
    profile.enrollment_samples_count = 0
    profile.is_enrolled = False
    profile.model_version += 1
    profile.last_trained_at = None
    profile.save()
    invalidate_user_model(request.user.pk)
    SecurityEvent.objects.create(
        user=request.user,
        event_type="data_deleted",
        severity="low",
        ip_address=get_client_ip(request),
        details=f"User deleted {count} stored encrypted biometric sample(s).",
    )
    messages.success(request, f"Deleted {count} encrypted biometric records and reset your ML profile.")
    return redirect("workspace")


@role_required("analyst", "admin")
def dashboard_view(request):
    """Security monitoring dashboard (SOC view for analysts & admins)."""
    now = timezone.now()
    day_ago = now - timezone.timedelta(hours=24)

    stats = {
        "total_users": User.objects.count(),
        "enrolled_users": UserProfile.objects.filter(is_enrolled=True).count(),
        "active_sessions": AuthSession.objects.filter(is_active=True).count(),
        "suspicious_sessions": AuthSession.objects.filter(is_suspicious=True).count(),
        "failed_logins_24h": LoginAttempt.objects.filter(success=False, created_at__gte=day_ago).count(),
        "mfa_challenges": MFAChallenge.objects.count(),
        "avg_risk": round(
            BehavioralSample.objects.exclude(risk_score__isnull=True).aggregate(avg=Avg("risk_score"))["avg"] or 0.0,
            1,
        ),
        "high_events": SecurityEvent.objects.filter(severity__in=["high", "critical"]).count(),
    }

    recent_attempts = LoginAttempt.objects.all()[:15]
    sessions = AuthSession.objects.select_related("user").all()[:15]
    mfa_logs = MFAChallenge.objects.select_related("user").all()[:12]
    security_events = SecurityEvent.objects.select_related("user").all()[:20]
    scored_samples = list(
        BehavioralSample.objects.exclude(risk_score__isnull=True).order_by("-created_at")[:24]
    )
    scored_samples.reverse()

    event_breakdown = list(
        SecurityEvent.objects.values("event_type").annotate(count=Count("id")).order_by("-count")[:6]
    )

    chart_payload = {
        "labels": [s.created_at.strftime("%H:%M") for s in scored_samples],
        "risk": [round(s.risk_score or 0.0, 2) for s in scored_samples],
        "iforest": [round((s.iforest_anomaly_score or 0.0) * 100, 1) for s in scored_samples],
        "ocsvm": [round((s.ocsvm_anomaly_score or 0.0) * 100, 1) for s in scored_samples],
        "events_labels": [e["event_type"] for e in event_breakdown],
        "events_counts": [e["count"] for e in event_breakdown],
    }

    eval_summary = _load_evaluation_summary()

    return render(
        request,
        "dashboard.html",
        {
            "stats": stats,
            "recent_attempts": recent_attempts,
            "sessions": sessions,
            "mfa_logs": mfa_logs,
            "security_events": security_events,
            "eval_summary": eval_summary,
            "chart_payload_json": json.dumps(chart_payload),
            "is_admin": get_user_role(request.user) == "admin",
        },
    )


@require_POST
@role_required("admin")
def terminate_session_view(request, session_id: int):
    target = get_object_or_404(AuthSession, pk=session_id)
    target.is_active = False
    target.is_suspicious = True
    target.terminated_reason = f"Terminated by admin ({request.user.username})"
    target.save(update_fields=["is_active", "is_suspicious", "terminated_reason"])
    SecurityEvent.objects.create(
        user=target.user,
        event_type="session_terminated",
        severity="high",
        ip_address=get_client_ip(request),
        details=f"Session #{target.pk} terminated manually by admin {request.user.username}.",
    )
    messages.success(request, f"Terminated session for {target.user.username}.")
    return redirect("dashboard")


@require_GET
@role_required("analyst", "admin")
def ml_plot_view(request, filename: str):
    """Safely serve pre-generated ML evaluation PNGs (blocks path traversal)."""
    allowed = {
        "roc_comparison.png",
        "confusion_matrices.png",
        "far_frr_eer.png",
        "score_distributions.png",
    }
    if filename not in allowed:
        raise Http404("Plot not found.")
    plot_dir = Path(settings.ML_ARTIFACTS_DIR).resolve()
    target = (plot_dir / filename).resolve()
    if not target.is_file() or plot_dir not in target.parents:
        raise Http404("Plot not generated yet. Run manage.py evaluate_ml.")
    return FileResponse(open(target, "rb"), content_type="image/png")


@login_required
def export_page(request):
    return render(request, "export.html", {"is_privileged": get_user_role(request.user) in {"analyst", "admin"}})


def _export_queryset(request):
    role = get_user_role(request.user)
    if role in {"analyst", "admin"} and request.GET.get("scope") == "all":
        return BehavioralSample.objects.select_related("user").all()[:500]
    return BehavioralSample.objects.select_related("user").filter(user=request.user)[:500]


def _serialize_sample_row(sample: BehavioralSample, include_features: bool = False) -> dict:
    row = {
        "user": sample.user.username,
        "mode": sample.mode,
        "window_ms": sample.window_ms,
        "key_events": sample.key_events,
        "mouse_events": sample.mouse_events,
        "iforest_anomaly": sample.iforest_anomaly_score,
        "ocsvm_anomaly": sample.ocsvm_anomaly_score,
        "risk_score": sample.risk_score,
        "decision": sample.decision,
        "created_at": sample.created_at.isoformat(),
    }
    if include_features:
        aad = build_sample_aad(sample.user_id, sample.record_uuid, sample.mode)
        feats = decrypt_json(sample.encrypted_features, context=aad)
        row.update(feats)
    return row


@require_GET
@login_required
@rate_limit("export", limit=15, window_seconds=60)
def export_data(request, fmt: str):
    """Safe, role-scoped CSV / JSON / XLSX export with formula-injection protection."""
    fmt = fmt.lower()
    if fmt not in {"csv", "json", "xlsx"}:
        return JsonResponse({"status": "error", "message": "Unsupported export format."}, status=400)

    samples = list(_export_queryset(request))
    is_own_only = not (get_user_role(request.user) in {"analyst", "admin"} and request.GET.get("scope") == "all")
    stem = sanitize_filename_stem(f"behaviour_{request.user.username if is_own_only else 'all'}")
    rows = [_serialize_sample_row(s, include_features=is_own_only) for s in samples]

    if fmt == "json":
        resp = HttpResponse(json.dumps(rows, indent=2), content_type="application/json")
        resp["Content-Disposition"] = f'attachment; filename="{stem}.json"'
        return resp

    headers = list(rows[0].keys()) if rows else [
        "user", "mode", "window_ms", "iforest_anomaly", "ocsvm_anomaly", "risk_score", "decision", "created_at"
    ]

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(headers)
        for row in rows:
            writer.writerow([neutralize_csv_cell(row.get(h, "")) for h in headers])
        resp = HttpResponse(buf.getvalue(), content_type="text/csv; charset=utf-8")
        resp["Content-Disposition"] = f'attachment; filename="{stem}.csv"'
        return resp

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "BehaviourData"
    ws.append(headers)
    for row in rows:
        ws.append([neutralize_csv_cell(row.get(h, "")) for h in headers])
    out = io.BytesIO()
    wb.save(out)
    resp = HttpResponse(
        out.getvalue(),
        content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )
    resp["Content-Disposition"] = f'attachment; filename="{stem}.xlsx"'
    return resp
