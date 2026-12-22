"""Liveness and readiness (HTTP mapping only; probing lives in ``sentinel.system.readiness``)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request, Response

from sentinel.api.deps import StateDep, has_permission_optional
from sentinel.auth.permissions import Permission
from sentinel.system.readiness import ReadinessService

router = APIRouter(tags=["health"])


@router.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/readyz")
def readyz(request: Request, response: Response, state: StateDep) -> dict[str, Any]:
    report = ReadinessService(
        factory=state.factory,
        registry=state.registry,
        alembic_heads=state.alembic_heads,
        artifacts=state.artifacts,
        sandbox=state.sandbox,
        registry_sync_error=state.registry_sync_error,
    ).check()
    response.status_code = 200 if report.ready else 503
    body: dict[str, Any] = {
        "status": "ready" if report.ready else "not_ready",
        "checks": {
            name: ("ok" if c.ok else ("fail" if c.required else "unavailable")) for name, c in report.checks.items()
        },
    }
    if has_permission_optional(request, state, Permission.SYSTEM_DETAILS):
        body["details"] = {name: vars(c) for name, c in report.checks.items()}
    return body
