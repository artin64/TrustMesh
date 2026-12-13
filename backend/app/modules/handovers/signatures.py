"""Ed25519 signing helpers for canonical TrustMesh handover payloads."""
from __future__ import annotations

import base64
import hashlib
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from app.core.canonical import canonical_json
from app.core.errors import Unprocessable

_B64URL_KEY = re.compile(r"^[A-Za-z0-9_-]{43}$")
_B64URL_SIGNATURE = re.compile(r"^[A-Za-z0-9_-]{86}$")


def decode_key(value: str) -> bytes:
    """Decode the canonical unpadded base64url encoding of one 32-byte Ed25519 key."""
    if not isinstance(value, str) or not _B64URL_KEY.fullmatch(value):
        raise Unprocessable("Ed25519 public keys must be 32-byte unpadded base64url values.",
                            code="signing_key_invalid")
    try:
        raw = base64.urlsafe_b64decode(value + "=")
    except (ValueError, base64.binascii.Error) as exc:
        raise Unprocessable("Ed25519 public key encoding is invalid.", code="signing_key_invalid") from exc
    if len(raw) != 32 or base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != value:
        raise Unprocessable("Ed25519 public key encoding is invalid.", code="signing_key_invalid")
    return raw


def encode_bytes(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def key_id(public_key: bytes) -> str:
    if len(public_key) != 32:
        raise ValueError("Ed25519 public keys must contain 32 bytes")
    return "urn:trustmesh:key:ed25519:" + hashlib.sha256(public_key).hexdigest()


def signature_bytes(value: str) -> bytes:
    if not isinstance(value, str) or not _B64URL_SIGNATURE.fullmatch(value):
        raise Unprocessable("Ed25519 signatures must be 64-byte unpadded base64url values.",
                            code="signature_invalid")
    try:
        raw = base64.urlsafe_b64decode(value + "==")
    except (ValueError, base64.binascii.Error) as exc:
        raise Unprocessable("Ed25519 signature encoding is invalid.", code="signature_invalid") from exc
    if len(raw) != 64 or encode_bytes(raw) != value:
        raise Unprocessable("Ed25519 signature encoding is invalid.", code="signature_invalid")
    return raw


def verify_signature(public_key_b64: str, signature_b64: str, payload: dict) -> bool:
    """Verify Ed25519 over the exact RFC 8785 bytes; malformed or invalid signatures fail closed."""
    public_raw = decode_key(public_key_b64)
    signature = signature_bytes(signature_b64)
    try:
        Ed25519PublicKey.from_public_bytes(public_raw).verify(signature, canonical_json(payload))
    except InvalidSignature:
        return False
    return True
