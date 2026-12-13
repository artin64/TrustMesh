"""Application errors. Messages are safe to show to API clients."""
from __future__ import annotations

from typing import Any, Optional


class AppError(Exception):
    status_code = 400
    code = "bad_request"

    def __init__(self, message: str = "", *, code: Optional[str] = None, details: Any = None,
                 headers: Optional[dict[str, str]] = None):
        super().__init__(message or self.code)
        self.message = message or self.code.replace("_", " ")
        if code:
            self.code = code
        self.details = details
        self.headers = headers or {}


class BadRequest(AppError): status_code, code = 400, "bad_request"
class Unauthorized(AppError): status_code, code = 401, "unauthorized"
class Forbidden(AppError): status_code, code = 403, "forbidden"
class NotFound(AppError): status_code, code = 404, "not_found"
class Conflict(AppError): status_code, code = 409, "conflict"
class PayloadTooLarge(AppError): status_code, code = 413, "payload_too_large"
class UnsupportedMedia(AppError): status_code, code = 415, "unsupported_media_type"
class Unprocessable(AppError): status_code, code = 422, "unprocessable"
class TooManyRequests(AppError): status_code, code = 429, "rate_limited"
class ServiceUnavailable(AppError): status_code, code = 503, "service_unavailable"
