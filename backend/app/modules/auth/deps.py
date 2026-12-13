"""FastAPI dependencies: authentication, CSRF/Origin protection, RBAC, rate limiting."""
from __future__ import annotations

from typing import Callable, Optional

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.core.errors import Conflict, Forbidden, TooManyRequests, Unauthorized
from app.core.ratelimit import SlidingWindowLimiter
from app.core.rbac import Permission, has_permission
from app.core.storage import Storage
from app.core.tokens import constant_time_equals, csrf_token_for
from app.integrations.compellio import CompellioClient
from app.modules.auth.service import AuthContext, resolve_session

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
CSRF_EXEMPT_PATHS = frozenset({
    "/api/auth/login", "/api/auth/register", "/api/auth/password-reset/request",
    "/api/auth/password-reset/confirm", "/api/invitations/preview",
})
limiter = SlidingWindowLimiter()


def client_ip(request: Request) -> Optional[str]:
    return request.client.host if request.client else None


def csrf_protect(request: Request, settings: Settings = Depends(get_settings)) -> None:
    """Global dependency. Unsafe methods need (1) an allowed Origin when one is sent and
    (2) for session-bearing requests, the HMAC CSRF token bound to the session."""
    if request.method in SAFE_METHODS:
        return
    origin = request.headers.get("origin")
    if origin is not None and origin.rstrip("/") not in settings.origins:
        raise Forbidden("The request origin is not allowed.", code="origin_not_allowed")
    if request.url.path in CSRF_EXEMPT_PATHS:
        return
    token = request.cookies.get(settings.session_cookie_name)
    if not token:
        return  # unauthenticated: the auth dependency rejects it
    sent = request.headers.get("x-csrf-token", "")
    if not constant_time_equals(sent, csrf_token_for(token, settings.secret_key.get_secret_value())):
        raise Forbidden("CSRF token missing or invalid.", code="csrf_failed")


def hit_limit(settings: Settings, key: str, limit: int, window_seconds: int) -> None:
    if not settings.rate_limit_enabled:
        return
    ok, retry = limiter.hit(key, limit, window_seconds)
    if not ok:
        raise TooManyRequests("Too many requests. Please try again later.",
                              headers={"Retry-After": str(int(retry) + 1)})


def rate_limit(name: str, limit: int, window_seconds: int) -> Callable:
    def dependency(request: Request, settings: Settings = Depends(get_settings)) -> None:
        hit_limit(settings, f"{name}:{client_ip(request)}", limit, window_seconds)
    return dependency


def get_auth(request: Request, db: Session = Depends(get_db), settings: Settings = Depends(get_settings)) -> AuthContext:
    token = request.cookies.get(settings.session_cookie_name)
    if not token:
        raise Unauthorized("Authentication required.")
    return resolve_session(db, settings, token, ip=client_ip(request))


def require(*permissions: Permission) -> Callable:
    """Dependency factory: authenticated + active organization + every listed permission."""
    def dependency(ctx: AuthContext = Depends(get_auth)) -> AuthContext:
        if ctx.org_id is None or ctx.role is None:
            raise Conflict("Select an organization first.", code="no_active_organization")
        for permission in permissions:
            if not has_permission(ctx.role, permission):
                raise Forbidden("You do not have permission to perform this action.", code="permission_denied")
        return ctx
    return dependency


def get_storage(settings: Settings = Depends(get_settings)) -> Storage:
    return Storage(settings.storage_dir)


def get_registry_client(settings: Settings = Depends(get_settings)) -> Optional[CompellioClient]:
    """None when the integration is not (validly) configured."""
    cfg = settings.compellio_config()
    if cfg is None or cfg.problems():
        return None
    return CompellioClient(cfg)
