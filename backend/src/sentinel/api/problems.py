"""RFC 9457-style problem responses: ``{type, title, status, detail, error_class, correlation_id}``.

Validation errors never echo submitted values (they could be passwords).
"""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import OperationalError
from starlette.exceptions import HTTPException as StarletteHTTPException

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.logging import correlation_id_var

logger = logging.getLogger("sentinel.api")

STATUS_BY_CLASS: dict[ErrorClass, int] = {
    ErrorClass.AUTH_FAILED: 401,
    ErrorClass.PERMISSION_DENIED: 403,
    ErrorClass.POLICY_BLOCKED: 403,
    ErrorClass.SCOPE_BLOCKED: 403,
    ErrorClass.NOT_FOUND: 404,
    ErrorClass.CONFLICT: 409,
    ErrorClass.INVALID_INPUT: 422,
    ErrorClass.RATE_LIMITED: 429,
    ErrorClass.NOT_CONFIGURED: 503,
    ErrorClass.SANDBOX_UNAVAILABLE: 503,
    ErrorClass.TRANSIENT: 503,
}

_TITLES = {
    400: "Bad request",
    401: "Authentication required",
    403: "Forbidden",
    404: "Not found",
    405: "Method not allowed",
    409: "Conflict",
    413: "Request too large",
    421: "Wrong host name",
    422: "Invalid input",
    429: "Too many requests",
    500: "Internal error",
    503: "Service unavailable",
}


def problem(
    status: int,
    detail: str,
    error_class: ErrorClass | str,
    *,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    error = str(error_class)
    return JSONResponse(
        status_code=status,
        media_type="application/problem+json",
        headers=headers,
        content={
            "type": f"urn:sentinel:problem:{error.lower().replace('_', '-')}",
            "title": _TITLES.get(status, "Error"),
            "status": status,
            "detail": detail,
            "error_class": error,
            "correlation_id": correlation_id_var.get(),
        },
    )


def install(app: FastAPI) -> None:
    @app.exception_handler(OperationalError)
    async def _database(_: Request, exc: OperationalError) -> JSONResponse:
        """No connection, a lost connection or a query over its time limit. The driver's text stays in the log."""
        logger.error("database not available", extra={"error": type(exc.orig).__name__})
        return problem(
            503, "the database did not answer; try again", ErrorClass.TRANSIENT, headers={"Retry-After": "5"}
        )

    @app.exception_handler(Exception)
    async def _unexpected(_: Request, __: Exception) -> JSONResponse:
        return problem(500, "unexpected error; the log has the details", "INTERNAL")

    @app.exception_handler(SentinelError)
    async def _sentinel(_: Request, exc: SentinelError) -> JSONResponse:
        status = STATUS_BY_CLASS.get(exc.error_class, 500)
        headers = {"Retry-After": str(max(1, int(exc.retry_after_s)))} if exc.retry_after_s else None
        if status == 401:
            headers = {**(headers or {}), "WWW-Authenticate": 'Cookie realm="sentinel"'}
        return problem(status, exc.safe_message, exc.error_class, headers=headers)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        parts = [f"{'.'.join(str(p) for p in e.get('loc', ()))}: {e.get('msg', 'invalid')}" for e in exc.errors()[:8]]
        return problem(422, "; ".join(parts) or "invalid request", ErrorClass.INVALID_INPUT)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        error = ErrorClass.NOT_FOUND if exc.status_code == 404 else ErrorClass.INVALID_INPUT
        return problem(exc.status_code, str(exc.detail), error)
