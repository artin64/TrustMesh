"""Opaque tokens, CSRF tokens and password policy (no third-party deps)."""
from __future__ import annotations

import hashlib
import hmac
import secrets


def generate_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    """Only the hash of a session/invitation/reset token is ever stored."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def csrf_token_for(session_token: str, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), b"csrf:" + session_token.encode("utf-8"), hashlib.sha256).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


_COMMON = frozenset({
    "password", "password1", "password123", "123456789012", "qwertyuiopas", "qwerty123456",
    "administrator", "letmein12345", "welcome12345", "changeme1234", "iloveyou1234", "trustmesh1234",
})
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128


def password_problems(password: str, *, email: str = "", full_name: str = "") -> list[str]:
    """Length-first policy (NIST SP 800-63B style). Returns problem codes."""
    problems: list[str] = []
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append("too_short")
    if len(password) > MAX_PASSWORD_LENGTH:
        problems.append("too_long")
    low = password.lower()
    if low in _COMMON:
        problems.append("too_common")
    local = email.split("@", 1)[0].lower()
    if len(local) >= 4 and local in low:
        problems.append("contains_email")
    if len(set(password)) <= 3:
        problems.append("too_repetitive")
    return problems
