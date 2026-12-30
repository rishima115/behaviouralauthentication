"""Optional Firebase Realtime Database sync (disabled unless env vars are set)."""

from __future__ import annotations

import logging
import os

from django.conf import settings
from django.utils import timezone

logger = logging.getLogger("biometric")
_firebase_ready = False
_init_attempted = False


def _ensure_firebase():
    global _firebase_ready, _init_attempted
    if _init_attempted:
        return _firebase_ready
    _init_attempted = True

    cred_path = getattr(settings, "FIREBASE_CREDENTIALS_PATH", "")
    db_url = getattr(settings, "FIREBASE_DATABASE_URL", "")
    if not cred_path or not db_url or not os.path.isfile(cred_path):
        return False

    try:
        import firebase_admin
        from firebase_admin import credentials

        if not firebase_admin._apps:
            cred = credentials.Certificate(cred_path)
            firebase_admin.initialize_app(cred, {"databaseURL": db_url})
        _firebase_ready = True
    except Exception as exc:  # pragma: no cover - optional integration
        logger.warning("Firebase sync disabled (%s).", exc)
        _firebase_ready = False
    return _firebase_ready


def push_encrypted_sample(user_id: int, encrypted_envelope: str) -> bool:
    """Push only AES-256-GCM ciphertext (schema v2) to Firebase if configured."""
    if not _ensure_firebase():
        return False
    try:
        from firebase_admin import db
        db.reference(f"/users/{user_id}").push({
            "template_cipher": encrypted_envelope,
            "schema_version": 2,
            "created_at": timezone.now().isoformat(),
        })
        return True
    except Exception as exc:  # pragma: no cover - optional integration
        logger.warning("Firebase write failed (%s).", exc)
        return False
