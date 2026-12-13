"""TrustMesh API entry point (modular monolith)."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import __version__
from app.core.config import get_settings
from app.core.errors import AppError
from app.core.logging_setup import configure_logging
from app.core.middleware import BodySizeLimitMiddleware, RequestIdMiddleware, SecurityHeadersMiddleware
from app.core.storage import Storage
from app.modules.acknowledgments.router import router as acknowledgments_router
from app.modules.audit.router import router as audit_router
from app.modules.auth.deps import csrf_protect
from app.modules.auth.router import router as auth_router
from app.modules.capsules.router import router as capsules_router
from app.modules.dashboard.router import router as dashboard_router
from app.modules.evidence.router import router as evidence_router
from app.modules.health.router import router as health_router
from app.modules.handovers.router import router as handovers_router
from app.modules.incidents.router import router as incidents_router
from app.modules.memberships.router import invitations_router, members_router
from app.modules.notifications.router import router as notifications_router
from app.modules.organizations.router import router as organizations_router
from app.modules.registry.router import router as registry_router
from app.modules.telemetry.router import router as telemetry_router
from app.modules.verification.router import router as verification_router

log = logging.getLogger("trustmesh")
_CODES = {400: "bad_request", 401: "unauthorized", 403: "forbidden", 404: "not_found", 405: "method_not_allowed",
          409: "conflict", 413: "payload_too_large", 415: "unsupported_media_type", 422: "unprocessable"}


def _error(request: Request, status: int, code: str, message: str, details=None, headers: Optional[dict] = None):
    body = {"error": {"code": code, "message": message, "request_id": getattr(request.state, "request_id", None)}}
    if details is not None:
        body["error"]["details"] = details
    return JSONResponse(body, status_code=status, headers=headers)


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        Storage(settings.storage_dir)  # creates the private directories (0700)
        log.info("TrustMesh API %s starting (%s)", __version__, settings.environment)
        yield

    app = FastAPI(title="TrustMesh API", version=__version__, lifespan=lifespan, dependencies=[Depends(csrf_protect)],
                  docs_url=None, redoc_url=None, openapi_url=None if settings.is_production else "/api/openapi.json")
    # add_middleware: the LAST one added is the OUTERMOST.
    app.add_middleware(BodySizeLimitMiddleware, default_limit=1024 * 1024, upload_limit=settings.max_upload_bytes + 1024 * 1024)
    app.add_middleware(SecurityHeadersMiddleware, hsts=settings.session_cookie_secure)
    app.add_middleware(RequestIdMiddleware)

    @app.exception_handler(AppError)
    async def _app_error(request: Request, exc: AppError):
        return _error(request, exc.status_code, exc.code, exc.message, exc.details, exc.headers)

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError):
        details = [{"field": ".".join(str(p) for p in e["loc"] if p not in ("body", "query", "path")), "message": e["msg"]}
                   for e in exc.errors()]  # never echo the submitted values (they may be passwords)
        return _error(request, 422, "validation_error", "The request is invalid.", details)

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException):
        message = exc.detail if isinstance(exc.detail, str) else "Request failed."
        return _error(request, exc.status_code, _CODES.get(exc.status_code, "error"), message)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        log.exception("unhandled error on %s %s", request.method, request.url.path)
        return _error(request, 500, "internal_error", "An unexpected error occurred.")

    for router in (health_router, auth_router, organizations_router, members_router, invitations_router,
                   incidents_router, evidence_router, capsules_router, handovers_router, verification_router, acknowledgments_router, audit_router,
                   registry_router, notifications_router, dashboard_router, telemetry_router):
        app.include_router(router)
    return app


app = create_app()
