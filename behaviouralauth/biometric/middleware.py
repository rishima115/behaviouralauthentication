"""Security headers & continuous session enforcement middleware."""

from django.conf import settings
from django.contrib.auth import logout
from django.http import JsonResponse
from django.shortcuts import redirect
from django.utils import timezone

from .models import AuthSession, SecurityEvent
from .security import client_fingerprint, get_client_ip

EXEMPT_PATH_PREFIXES = (
    "/login/",
    "/register/",
    "/logout/",
    "/mfa/",
    "/static/",
    "/health/",
    "/favicon.ico",
)


class SecurityHeadersMiddleware:
    """Apply strict CSP, Permissions-Policy, and anti-sniffing headers."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self';",
        )
        response.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), accelerometer=(), gyroscope=()")
        response.setdefault("X-Content-Type-Options", "nosniff")
        response.setdefault("X-Frame-Options", "DENY")
        response.setdefault("Referrer-Policy", "same-origin")
        return response


class ContinuousAuthMiddleware:
    """Enforce session revocation, idle timeout, and step-up MFA gates."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        path = request.path
        if request.user.is_authenticated and not any(path.startswith(p) for p in EXEMPT_PATH_PREFIXES):
            session_key = request.session.session_key
            auth_session = AuthSession.objects.filter(session_key=session_key, user=request.user).first() if session_key else None

            if auth_session:
                # 1. Admin / risk-policy termination check
                if not auth_session.is_active:
                    return self._kill_session(request, auth_session.terminated_reason or "Session terminated by security policy.")

                # 2. Idle timeout enforcement
                idle_limit = getattr(settings, "SESSION_IDLE_TIMEOUT_SECONDS", 900)
                if (timezone.now() - auth_session.last_activity).total_seconds() > idle_limit:
                    auth_session.is_active = False
                    auth_session.terminated_reason = "Idle session timeout exceeded."
                    auth_session.save(update_fields=["is_active", "terminated_reason"])
                    SecurityEvent.objects.create(
                        user=request.user,
                        event_type="session_terminated",
                        severity="low",
                        ip_address=get_client_ip(request),
                        details="Session expired due to inactivity policy.",
                    )
                    return self._kill_session(request, "Session expired due to inactivity.")

                # 3. User-Agent / client binding anomaly check
                current_fp = client_fingerprint(request)
                if auth_session.user_agent_hash and auth_session.user_agent_hash != current_fp:
                    auth_session.is_active = False
                    auth_session.is_suspicious = True
                    auth_session.terminated_reason = "Client fingerprint mismatch (possible session hijack)."
                    auth_session.save(update_fields=["is_active", "is_suspicious", "terminated_reason"])
                    SecurityEvent.objects.create(
                        user=request.user,
                        event_type="session_hijack_suspected",
                        severity="critical",
                        ip_address=get_client_ip(request),
                        details="Session User-Agent/Accept-Language hash changed mid-session.",
                    )
                    return self._kill_session(request, "Suspicious session change detected. Please sign in again.")

                # 4. Step-up MFA gate
                if request.session.get("mfa_required") and not request.session.get("mfa_passed"):
                    if path.startswith("/api/"):
                        return JsonResponse(
                            {"status": "mfa_required", "message": "Step-up MFA verification required.", "redirect": "/mfa/challenge/"},
                            status=403,
                        )
                    return redirect("mfa_challenge")

                # Update activity timestamp smoothly
                AuthSession.objects.filter(pk=auth_session.pk).update(last_activity=timezone.now())

        return self.get_response(request)

    @staticmethod
    def _kill_session(request, message: str):
        logout(request)
        if request.path.startswith("/api/"):
            return JsonResponse({"status": "terminated", "message": message, "redirect": "/login/"}, status=401)
        from django.contrib import messages
        messages.warning(request, message)
        return redirect("login")
