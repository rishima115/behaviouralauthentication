import secrets
import uuid
import numpy as np
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand
from django.utils import timezone

from biometric.crypto import build_sample_aad, encrypt_json
from biometric.evaluate_models import generate_benchmark_dataset
from biometric.ml_engine import invalidate_user_model
from biometric.models import BehavioralSample, LoginAttempt, MFAChallenge, SecurityEvent, UserProfile
from biometric.security import FEATURE_NAMES

User = get_user_model()


class Command(BaseCommand):
    help = "Seed local demo users (user/analyst/admin) and sample security telemetry."

    def handle(self, *args, **options):
        demo_pw = secrets.token_urlsafe(12) + "A1!"
        accounts = [
            ("alice", "user", False, False),
            ("analyst1", "analyst", False, True),
            ("admin1", "admin", True, True),
        ]
        dataset = generate_benchmark_dataset(n_users=4, enroll_per_user=10, genuine_test_per_user=5, seed=7)

        for idx, (username, role, is_super, is_staff) in enumerate(accounts):
            user, created = User.objects.get_or_create(
                username=username,
                defaults={
                    "email": f"{username}@example.local",
                    "is_superuser": is_super,
                    "is_staff": is_staff,
                },
            )
            if created:
                user.set_password(demo_pw)
                user.save()
            profile, _ = UserProfile.objects.get_or_create(user=user, defaults={"role": role})
            profile.role = role

            if profile.enrollment_samples_count == 0:
                for row in dataset[idx]["enroll"]:
                    feats = {name: round(float(val), 4) for name, val in zip(FEATURE_NAMES, row)}
                    rec_uuid = uuid.uuid4()
                    aad = build_sample_aad(user.pk, rec_uuid, "enroll")
                    BehavioralSample.objects.create(
                        record_uuid=rec_uuid,
                        user=user,
                        mode="enroll",
                        encrypted_features=encrypt_json(feats, context=aad),
                        window_ms=15000,
                        key_events=42,
                        mouse_events=95,
                        iforest_anomaly_score=0.14,
                        ocsvm_anomaly_score=0.17,
                        risk_score=16.5,
                        decision="allow",
                    )
                profile.enrollment_samples_count = 10
                profile.is_enrolled = True
                profile.model_version = 1
                profile.last_trained_at = timezone.now()
                profile.save()
                invalidate_user_model(user.pk)

        alice = User.objects.get(username="alice")
        if LoginAttempt.objects.count() == 0:
            LoginAttempt.objects.bulk_create([
                LoginAttempt(username_submitted="alice", user=alice, ip_address="127.0.0.1", success=True, risk_score=18.2, reason="Verified behavioural profile"),
                LoginAttempt(username_submitted="alice", user=alice, ip_address="198.51.100.14", success=False, risk_score=81.4, reason="Invalid password"),
                LoginAttempt(username_submitted="alice", user=alice, ip_address="198.51.100.14", success=False, risk_score=84.1, reason="Invalid password"),
                LoginAttempt(username_submitted="admin1", user=None, ip_address="203.0.113.22", success=False, risk_score=None, reason="Locked out (brute-force guard)"),
            ])
        if SecurityEvent.objects.count() == 0:
            SecurityEvent.objects.bulk_create([
                SecurityEvent(user=alice, event_type="anomaly_detected", severity="high", ip_address="198.51.100.14", details="Typing dwell_avg deviated +3.1σ during continuous auth check."),
                SecurityEvent(user=alice, event_type="replay_attack", severity="high", ip_address="203.0.113.9", details="Duplicate nonce detected (potential replay attack)."),
                SecurityEvent(user=None, event_type="tampering", severity="medium", ip_address="203.0.113.9", details="HMAC-SHA256 payload signature mismatch detected."),
                SecurityEvent(user=alice, event_type="impersonation_test", severity="medium", ip_address="127.0.0.1", details="Simulated impostor profile scored risk=88.6 (blocked)."),
            ])
        if MFAChallenge.objects.count() == 0:
            MFAChallenge.objects.create(
                user=alice,
                trigger_reason="Continuous auth anomaly score 61.8 exceeded MFA threshold.",
                risk_score=61.8,
                status="verified",
                attempts=1,
                resolved_at=timezone.now(),
            )

        self.stdout.write(self.style.SUCCESS("Seeded demo accounts: alice (user), analyst1 (analyst), admin1 (admin)."))
        self.stdout.write(f"Generated password for newly created demo accounts: {demo_pw}")
        self.stdout.write("Tip: change passwords immediately or set your own via createsuperuser.")
