from django.conf import settings
from django.core.management.base import BaseCommand
from django.utils import timezone

from biometric.models import BehavioralSample, LoginAttempt, SecurityEvent, UsedNonce


class Command(BaseCommand):
    help = "Apply data retention policy by purging expired behavioural samples, nonces, and logs."

    def add_arguments(self, parser):
        parser.add_argument("--days", type=int, default=settings.DATA_RETENTION_DAYS)

    def handle(self, *args, **options):
        days = max(1, options["days"])
        cutoff = timezone.now() - timezone.timedelta(days=days)

        # Keep enrollment templates only if recently refreshed; purge continuous/test logs older than cutoff.
        samples_del, _ = BehavioralSample.objects.filter(created_at__lt=cutoff).exclude(mode="enroll").delete()
        attempts_del, _ = LoginAttempt.objects.filter(created_at__lt=cutoff).delete()
        events_del, _ = SecurityEvent.objects.filter(created_at__lt=cutoff).delete()
        nonces_del, _ = UsedNonce.objects.filter(expires_at__lt=timezone.now()).delete()

        self.stdout.write(
            self.style.SUCCESS(
                f"Purged (retention={days}d): samples={samples_del}, "
                f"attempts={attempts_del}, events={events_del}, nonces={nonces_del}"
            )
        )
