"""Database models for RBAC, encrypted templates, sessions, MFA, and audit logs."""

import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone


class UserProfile(models.Model):
    ROLE_CHOICES = [
        ("user", "Standard User"),
        ("analyst", "Security Analyst"),
        ("admin", "Administrator"),
    ]

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="profile")
    role = models.CharField(max_length=16, choices=ROLE_CHOICES, default="user")
    mfa_enabled = models.BooleanField(default=False)
    totp_secret_cipher = models.TextField(blank=True, default="")
    enrollment_samples_count = models.PositiveIntegerField(default=0)
    is_enrolled = models.BooleanField(default=False)
    model_version = models.PositiveIntegerField(default=0)
    last_trained_at = models.DateTimeField(null=True, blank=True)
    locked_until = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    @property
    def is_locked(self) -> bool:
        return bool(self.locked_until and self.locked_until > timezone.now())

    def __str__(self) -> str:
        return f"{self.user.username} ({self.role})"


class BehavioralSample(models.Model):
    """Encrypted feature window stored at rest with AES-256-GCM.

    Raw keystrokes and passwords are never collected or persisted.
    """

    MODE_CHOICES = [
        ("enroll", "Enrollment"),
        ("login", "Login Verification"),
        ("continuous", "Continuous Auth"),
        ("impersonation_test", "Impersonation Test"),
    ]

    record_uuid = models.UUIDField(default=uuid.uuid4, editable=False, unique=True, db_index=True)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="behavioral_samples")
    mode = models.CharField(max_length=24, choices=MODE_CHOICES, default="enroll")
    encrypted_features = models.TextField()
    window_ms = models.PositiveIntegerField(default=15000)
    key_events = models.PositiveIntegerField(default=0)
    mouse_events = models.PositiveIntegerField(default=0)

    # Scored outputs (non-sensitive numeric telemetry for dashboards & evaluation)
    iforest_anomaly_score = models.FloatField(null=True, blank=True)
    ocsvm_anomaly_score = models.FloatField(null=True, blank=True)
    risk_score = models.FloatField(null=True, blank=True)
    decision = models.CharField(max_length=24, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]


class AuthSession(models.Model):
    """Tracks active server-side sessions for continuous risk scoring and kill switches."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="auth_sessions")
    session_key = models.CharField(max_length=64, unique=True, db_index=True)
    ip_address = models.CharField(max_length=64)
    user_agent_hash = models.CharField(max_length=64)
    user_agent_short = models.CharField(max_length=120, blank=True, default="")
    current_risk_score = models.FloatField(default=0.0)
    max_risk_score = models.FloatField(default=0.0)
    is_suspicious = models.BooleanField(default=False)
    mfa_verified = models.BooleanField(default=False)
    is_active = models.BooleanField(default=True, db_index=True)
    terminated_reason = models.CharField(max_length=160, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    last_activity = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-last_activity"]


class LoginAttempt(models.Model):
    username_submitted = models.CharField(max_length=150, db_index=True)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)
    ip_address = models.CharField(max_length=64, db_index=True)
    success = models.BooleanField(default=False)
    risk_score = models.FloatField(null=True, blank=True)
    reason = models.CharField(max_length=160, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]


class MFAChallenge(models.Model):
    STATUS_CHOICES = [
        ("pending", "Pending"),
        ("verified", "Verified"),
        ("failed", "Failed"),
        ("expired", "Expired"),
    ]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="mfa_challenges")
    session_key = models.CharField(max_length=64, blank=True, default="")
    trigger_reason = models.CharField(max_length=180)
    risk_score = models.FloatField(default=0.0)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default="pending")
    attempts = models.PositiveSmallIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    resolved_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]


class SecurityEvent(models.Model):
    SEVERITY_CHOICES = [
        ("low", "Low"),
        ("medium", "Medium"),
        ("high", "High"),
        ("critical", "Critical"),
    ]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)
    event_type = models.CharField(max_length=48, db_index=True)
    severity = models.CharField(max_length=12, choices=SEVERITY_CHOICES, default="low")
    ip_address = models.CharField(max_length=64, blank=True, default="")
    details = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]


class UsedNonce(models.Model):
    """Stores SHA-256 hashes of consumed API nonces to prevent replay attacks."""

    nonce_hash = models.CharField(max_length=64, unique=True, db_index=True)
    expires_at = models.DateTimeField(db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
