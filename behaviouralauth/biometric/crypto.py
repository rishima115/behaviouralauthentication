"""AES-256-GCM template encryption with HKDF key derivation and AAD binding."""

import base64
import binascii
import json
import os
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings

ENVELOPE_VERSION = "v1"
NONCE_SIZE = 12  # 96-bit GCM nonce
KEY_SIZE = 32    # 256-bit AES key


class DecryptionError(ValueError):
    """Raised when ciphertext is malformed, corrupted, or fails authentication."""


def _parse_key(raw: str, purpose: str = "biometric-template-v1") -> bytes:
    """Accept a URL-safe base64 32-byte key or derive a 32-byte key via HKDF."""
    raw = raw.strip()
    try:
        decoded = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        if len(decoded) == KEY_SIZE:
            return decoded
    except (binascii.Error, ValueError):
        pass

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=b"behaviouralauth-hkdf-salt-v1",
        info=purpose.encode("utf-8"),
    )
    return hkdf.derive(raw.encode("utf-8"))


def _active_key() -> bytes:
    configured = getattr(settings, "TEMPLATE_ENCRYPTION_KEY", "")
    if configured:
        return _parse_key(configured)
    # Derive from Django SECRET_KEY in local dev/tests when no dedicated key is set.
    return _parse_key(settings.SECRET_KEY, purpose="biometric-dev-fallback-v1")


def _decryption_keys() -> list[bytes]:
    keys = [_active_key()]
    for old_key in getattr(settings, "TEMPLATE_ENCRYPTION_OLD_KEYS", []):
        if old_key.strip():
            keys.append(_parse_key(old_key))
    return keys


def _format_aad(context: str) -> bytes:
    return f"behaviouralauth:{ENVELOPE_VERSION}:{context}".encode("utf-8")


def build_sample_aad(user_id: int, record_uuid: object, mode: str) -> str:
    """Bind ciphertext to the owning user, individual record UUID, and sample mode.

    Prevents swapping encrypted templates across users, across records of the
    same user, or promoting a continuous/test sample into an enrollment template.
    """
    return f"sample:user:{user_id}:record:{record_uuid}:mode:{mode}"


def encrypt_bytes(plaintext: bytes, context: str = "default") -> str:
    """Encrypt bytes with AES-256-GCM and bind ciphertext to context via AAD."""
    nonce = os.urandom(NONCE_SIZE)
    cipher = AESGCM(_active_key()).encrypt(nonce, plaintext, _format_aad(context))
    nonce_b64 = base64.urlsafe_b64encode(nonce).decode("ascii")
    cipher_b64 = base64.urlsafe_b64encode(cipher).decode("ascii")
    return f"{ENVELOPE_VERSION}:{nonce_b64}:{cipher_b64}"


def decrypt_bytes(envelope: str, context: str = "default") -> bytes:
    """Verify and decrypt an AES-256-GCM envelope. Supports key rotation."""
    parts = envelope.split(":")
    if len(parts) != 3 or parts[0] != ENVELOPE_VERSION:
        raise DecryptionError("Unsupported or malformed ciphertext envelope.")

    try:
        nonce = base64.urlsafe_b64decode(parts[1])
        ciphertext = base64.urlsafe_b64decode(parts[2])
    except (binascii.Error, ValueError) as exc:
        raise DecryptionError("Invalid base64 encoding in envelope.") from exc

    if len(nonce) != NONCE_SIZE:
        raise DecryptionError("Invalid GCM nonce length.")

    aad = _format_aad(context)
    for key in _decryption_keys():
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, aad)
        except InvalidTag:
            continue

    raise DecryptionError("Authentication tag check failed (wrong key or tampered data).")


def encrypt_json(payload: Any, context: str = "default") -> str:
    encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return encrypt_bytes(encoded, context=context)


def decrypt_json(envelope: str, context: str = "default") -> Any:
    return json.loads(decrypt_bytes(envelope, context=context).decode("utf-8"))
