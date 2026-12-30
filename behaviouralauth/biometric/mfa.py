"""RFC 6238 TOTP MFA helper (zero external OTP dependency) with QR generation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import secrets
import struct
import time
from urllib.parse import quote

import qrcode


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _hotp(secret_b32: str, counter: int, digits: int = 6) -> str:
    padded = secret_b32.upper() + "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()  # noqa: S324 - RFC 6238 requires SHA-1
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code_int).zfill(digits)


def current_totp_code(secret_b32: str, period: int = 30) -> str:
    return _hotp(secret_b32, int(time.time() // period))


def verify_totp_code(secret_b32: str, submitted_code: str, period: int = 30, skew: int = 1) -> bool:
    code = (submitted_code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != 6:
        return False
    step = int(time.time() // period)
    for delta in range(-skew, skew + 1):
        expected = _hotp(secret_b32, step + delta)
        if hmac.compare_digest(expected, code):
            return True
    return False


def build_provisioning_uri(secret_b32: str, username: str, issuer: str = "BehaviouralAuth") -> str:
    label = quote(f"{issuer}:{username}")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def qr_data_uri(uri: str) -> str:
    """Return an inline PNG data URI for displaying the MFA QR code."""
    img = qrcode.make(uri, box_size=5, border=2)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"
