"""Input validation, rate limiting, replay/HMAC checks, RBAC, and safe paths."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import time
from functools import wraps
from pathlib import Path
from typing import Any

from django.conf import settings
from django.core.cache import cache
from django.http import HttpResponseForbidden, JsonResponse
from django.utils import timezone

# Canonical 16-feature schema extracted over uniform 15s windows.
# Unreliable device orientation / touch-pressure sensors were intentionally removed.
FEATURE_SPECS: dict[str, tuple[float, float]] = {
    "cpm": (0.0, 1500.0),
    "error_rate": (0.0, 1.0),
    "dwell_avg": (0.0, 2000.0),
    "dwell_std": (0.0, 1500.0),
    "dwell_median": (0.0, 2000.0),
    "flight_avg": (0.0, 5000.0),
    "flight_std": (0.0, 5000.0),
    "flight_median": (0.0, 5000.0),
    "dd_avg": (0.0, 6000.0),
    "rhythm_cv": (0.0, 5.0),
    "click_dwell_avg": (0.0, 3000.0),
    "click_interval_avg": (0.0, 30000.0),
    "double_click_count": (0.0, 200.0),
    "mouse_velocity_avg": (0.0, 10000.0),
    "mouse_velocity_std": (0.0, 10000.0),
    "mouse_straightness": (0.0, 1.0),
}

FEATURE_NAMES: list[str] = list(FEATURE_SPECS.keys())

# Explicitly reject fields that could contain raw keystrokes or credentials.
FORBIDDEN_KEYS = frozenset({
    "password", "pass", "pwd", "raw_keys", "keystrokes", "key_value",
    "typed_text", "text", "secret", "input_value", "key_chars",
})

ALLOWED_ENVELOPE_KEYS = frozenset({
    "features", "window_ms", "key_events", "mouse_events",
    "timestamp", "nonce", "signature", "mode",
})

SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{12,128}$")


class ValidationError(ValueError):
    """Raised when an API payload fails schema or security validation."""


def get_client_ip(request) -> str:
    """Extract client IP while respecting X-Forwarded-For behind a single proxy."""
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return (request.META.get("REMOTE_ADDR") or "unknown")[:64]


def client_fingerprint(request) -> str:
    """Compute a stable SHA-256 fingerprint of non-PII client metadata."""
    ua = request.META.get("HTTP_USER_AGENT", "")[:256]
    lang = request.META.get("HTTP_ACCEPT_LANGUAGE", "")[:64]
    return hashlib.sha256(f"{ua}|{lang}".encode("utf-8")).hexdigest()


def check_rate_limit(scope: str, identifier: str, limit: int, window_seconds: int) -> bool:
    """Fixed-window counter in Django cache (Redis when REDIS_URL is configured).

    Returns True if the request is allowed. `add` + `incr` are atomic in Redis;
    LocMemCache is intended only for single-process local development and tests.
    """
    bucket = int(time.time() // max(1, window_seconds))
    digest = hashlib.sha256(f"{scope}:{identifier}".encode("utf-8")).hexdigest()[:24]
    key = f"rl:{digest}:{bucket}"
    added = cache.add(key, 1, timeout=window_seconds + 2)
    if added:
        return True
    try:
        current = cache.incr(key)
    except ValueError:
        cache.set(key, 1, timeout=window_seconds + 2)
        return True
    return current <= limit


def rate_limit(scope: str, limit: int = 30, window_seconds: int = 60):
    """Decorator enforcing per-IP (and per-user when logged in) API rate limits."""
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(request, *args, **kwargs):
            ident = f"u:{request.user.pk}" if request.user.is_authenticated else f"ip:{get_client_ip(request)}"
            if not check_rate_limit(scope, ident, limit, window_seconds):
                from .models import SecurityEvent
                SecurityEvent.objects.create(
                    user=request.user if request.user.is_authenticated else None,
                    event_type="rate_limit",
                    severity="medium",
                    ip_address=get_client_ip(request),
                    details=f"Rate limit exceeded on scope '{scope}' ({limit}/{window_seconds}s).",
                )
                return JsonResponse(
                    {"status": "error", "message": "Too many requests. Please slow down."},
                    status=429,
                )
            return view_func(request, *args, **kwargs)
        return wrapper
    return decorator


def validate_behaviour_payload(raw_data: Any) -> tuple[dict[str, float], dict[str, Any]]:
    """Strictly validate behavioural JSON payload and block raw keystroke fields."""
    if not isinstance(raw_data, dict):
        raise ValidationError("JSON object expected.")

    # Reject any unexpected/forbidden top-level fields.
    lower_keys = {k.lower() for k in raw_data.keys() if isinstance(k, str)}
    leaked = lower_keys & FORBIDDEN_KEYS
    if leaked:
        raise ValidationError(f"Sensitive raw fields are not permitted: {sorted(leaked)}")

    unknown_top = set(raw_data.keys()) - ALLOWED_ENVELOPE_KEYS
    if unknown_top:
        raise ValidationError(f"Unexpected payload fields: {sorted(unknown_top)}")

    features_in = raw_data.get("features")
    if not isinstance(features_in, dict):
        raise ValidationError("'features' object is required.")

    feature_lower = {k.lower() for k in features_in.keys() if isinstance(k, str)}
    leaked_feat = feature_lower & FORBIDDEN_KEYS
    if leaked_feat:
        raise ValidationError(f"Sensitive raw fields are not permitted: {sorted(leaked_feat)}")

    unknown_feats = set(features_in.keys()) - set(FEATURE_SPECS.keys())
    if unknown_feats:
        raise ValidationError(f"Unknown feature keys: {sorted(unknown_feats)}")

    cleaned: dict[str, float] = {}
    for name, (low, high) in FEATURE_SPECS.items():
        if name not in features_in:
            raise ValidationError(f"Missing required feature: '{name}'.")
        val = features_in[name]
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise ValidationError(f"Feature '{name}' must be a number.")
        fval = float(val)
        if not math.isfinite(fval) or fval < low or fval > high:
            raise ValidationError(f"Feature '{name}' out of bounds [{low}, {high}].")
        cleaned[name] = round(fval, 4)

    meta: dict[str, Any] = {
        "window_ms": _validate_int(raw_data.get("window_ms", 15000), 1000, 120000, "window_ms"),
        "key_events": _validate_int(raw_data.get("key_events", 0), 0, 5000, "key_events"),
        "mouse_events": _validate_int(raw_data.get("mouse_events", 0), 0, 20000, "mouse_events"),
        "timestamp": raw_data.get("timestamp"),
        "nonce": raw_data.get("nonce", ""),
        "signature": raw_data.get("signature", ""),
    }
    return cleaned, meta


def _validate_int(value: Any, low: int, high: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"Field '{name}' must be an integer.")
    if value < low or value > high:
        raise ValidationError(f"Field '{name}' must be between {low} and {high}.")
    return value


def canonical_signing_string(features: dict[str, float], timestamp: int | float, nonce: str) -> str:
    """Build a deterministic string matching JavaScript JSON number serialization."""
    normalized = {}

    for k in FEATURE_NAMES:
        value = float(features[k])
        normalized[k] = int(value) if value.is_integer() else value

    canonical_features = json.dumps(
        normalized,
        separators=(",", ":"),
        sort_keys=True,
    )
    return f"{int(timestamp)}:{nonce}:{canonical_features}"


def compute_payload_signature(signing_secret: str, features: dict[str, float], timestamp: int | float, nonce: str) -> str:
    msg = canonical_signing_string(features, timestamp, nonce).encode("utf-8")
    return hmac.new(signing_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_replay_and_signature(
    *,
    user,
    signing_secret: str,
    features: dict[str, float],
    timestamp: Any,
    nonce: str,
    signature: str,
    ip_address: str,
    require_signature: bool = True,
) -> tuple[bool, str, str]:
    """Validate timestamp freshness, unique nonce, and session HMAC-SHA256 binding.

    Threat-model note: Because the per-session signing secret is delivered to
    browser JavaScript, HMAC-SHA256 prevents accidental payload corruption and
    casual replay/tampering outside the browser — it does NOT prove physical
    human origin if the browser itself is compromised. Primary defense relies
    on server-side behavioural scoring, nonces, CSRF, rate limits, and TOTP MFA.

    Returns (ok, error_message, event_type).
    """
    from .models import SecurityEvent, UsedNonce

    if not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool):
        return False, "Missing or invalid timestamp.", "tampering"

    now_sec = time.time()
    ts_sec = float(timestamp) / 1000.0 if timestamp > 1e12 else float(timestamp)
    window = getattr(settings, "REPLAY_WINDOW_SECONDS", 60)
    if abs(now_sec - ts_sec) > window:
        SecurityEvent.objects.create(
            user=user,
            event_type="replay_attack",
            severity="high",
            ip_address=ip_address,
            details=f"Stale/future timestamp rejected (drift={abs(now_sec - ts_sec):.1f}s).",
        )
        return False, "Request timestamp outside acceptable window.", "replay_attack"

    if not isinstance(nonce, str) or not NONCE_RE.match(nonce):
        return False, "Missing or malformed nonce.", "tampering"

    nonce_hash = hashlib.sha256(f"{user.pk if user else 'anon'}:{nonce}".encode("utf-8")).hexdigest()
    # Atomic uniqueness check backed by DB (works across multiple workers).
    _, created = UsedNonce.objects.get_or_create(
        nonce_hash=nonce_hash,
        defaults={
            "expires_at": timezone.now() + timezone.timedelta(seconds=window * 3),
        },
    )
    if not created:
        SecurityEvent.objects.create(
            user=user,
            event_type="replay_attack",
            severity="high",
            ip_address=ip_address,
            details="Duplicate nonce detected (potential replay attack).",
        )
        return False, "Duplicate request nonce detected.", "replay_attack"

    if require_signature:
        if not signing_secret or not isinstance(signature, str) or not signature:
            return False, "Missing request integrity signature.", "tampering"
        expected = compute_payload_signature(signing_secret, features, timestamp, nonce)
        if not hmac.compare_digest(expected, signature):
            SecurityEvent.objects.create(
                user=user,
                event_type="tampering",
                severity="high",
                ip_address=ip_address,
                details="HMAC-SHA256 payload signature mismatch detected.",
            )
            return False, "Request integrity verification failed.", "tampering"

    return True, "", ""


def sanitize_filename_stem(name: str, fallback: str = "export") -> str:
    """Prevent path traversal and header injection in generated filenames."""
    stem = Path(name).name.split(".")[0]
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "", stem)[:48]
    if not cleaned or not SAFE_FILENAME_RE.match(cleaned):
        return fallback
    return cleaned


def safe_resolve_under(base_dir: Path, filename: str) -> Path:
    """Resolve a filename strictly inside base_dir; raises ValidationError on escape."""
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        raise ValidationError("Invalid filename.")
    base_resolved = base_dir.resolve()
    target = (base_resolved / filename).resolve()
    try:
        target.relative_to(base_resolved)
    except ValueError as exc:
        raise ValidationError("Path traversal attempt blocked.") from exc
    return target


def neutralize_csv_cell(value: Any) -> Any:
    """Mitigate CSV/Excel formula injection (DDE) in exported strings."""
    if isinstance(value, str) and value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def get_user_role(user) -> str:
    if not user or not user.is_authenticated:
        return "anonymous"
    if user.is_superuser:
        return "admin"
    profile = getattr(user, "profile", None)
    return profile.role if profile else "user"


def role_required(*allowed_roles: str):
    """Restrict view access by UserProfile.role (RBAC)."""
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(request, *args, **kwargs):
            if not request.user.is_authenticated:
                if request.path.startswith("/api/"):
                    return JsonResponse({"status": "error", "message": "Authentication required."}, status=401)
                from django.contrib.auth.views import redirect_to_login
                return redirect_to_login(request.get_full_path())

            role = get_user_role(request.user)
            if role not in allowed_roles:
                from .models import SecurityEvent
                SecurityEvent.objects.create(
                    user=request.user,
                    event_type="access_denied",
                    severity="medium",
                    ip_address=get_client_ip(request),
                    details=f"Role '{role}' denied access to {request.path} (requires {allowed_roles}).",
                )
                if request.path.startswith("/api/"):
                    return JsonResponse({"status": "error", "message": "Insufficient permissions."}, status=403)
                return HttpResponseForbidden("403 Forbidden: insufficient role permissions.")
            return view_func(request, *args, **kwargs)
        return wrapper
    return decorator
