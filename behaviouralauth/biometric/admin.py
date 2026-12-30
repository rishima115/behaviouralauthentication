from django.contrib import admin

from .models import AuthSession, BehavioralSample, LoginAttempt, MFAChallenge, SecurityEvent, UserProfile


@admin.register(UserProfile)
class UserProfileAdmin(admin.ModelAdmin):
    list_display = ("user", "role", "is_enrolled", "enrollment_samples_count", "mfa_enabled", "locked_until")
    list_filter = ("role", "is_enrolled", "mfa_enabled")
    search_fields = ("user__username", "user__email")
    readonly_fields = ("totp_secret_cipher",)


@admin.register(BehavioralSample)
class BehavioralSampleAdmin(admin.ModelAdmin):
    list_display = ("user", "mode", "iforest_anomaly_score", "ocsvm_anomaly_score", "risk_score", "decision", "created_at")
    list_filter = ("mode", "decision")
    readonly_fields = ("encrypted_features",)


@admin.register(AuthSession)
class AuthSessionAdmin(admin.ModelAdmin):
    list_display = ("user", "ip_address", "current_risk_score", "is_suspicious", "is_active", "last_activity")
    list_filter = ("is_active", "is_suspicious", "mfa_verified")


@admin.register(LoginAttempt)
class LoginAttemptAdmin(admin.ModelAdmin):
    list_display = ("username_submitted", "ip_address", "success", "risk_score", "reason", "created_at")
    list_filter = ("success",)


@admin.register(MFAChallenge)
class MFAChallengeAdmin(admin.ModelAdmin):
    list_display = ("user", "status", "risk_score", "attempts", "trigger_reason", "created_at")
    list_filter = ("status",)


@admin.register(SecurityEvent)
class SecurityEventAdmin(admin.ModelAdmin):
    list_display = ("event_type", "severity", "user", "ip_address", "created_at")
    list_filter = ("event_type", "severity")
    search_fields = ("details", "ip_address")
