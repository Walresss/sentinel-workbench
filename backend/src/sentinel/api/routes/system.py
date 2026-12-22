"""/api/v1/audit-events and /api/v1/system/execution (HTTP mapping only)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query

from sentinel.analysis.engines import engine_statuses
from sentinel.api.deps import DbDep, StateDep, require
from sentinel.api.schemas import AuditEventOut, EngineOut, ExecutionOut, OverviewOut, Page, ToolRunCount
from sentinel.audit.service import list_events, verify_chain
from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal
from sentinel.core.platform import IS_WINDOWS, platform_summary
from sentinel.system.overview import OverviewService

router = APIRouter(prefix="/api/v1", tags=["system"])
AuditDep = Annotated[Principal, Depends(require(Permission.AUDIT_READ))]
ReaderDep = Annotated[Principal, Depends(require(Permission.READ))]


@router.get("/audit-events")
def list_audit_events(
    _: AuditDep,
    session: DbDep,
    action: Annotated[str | None, Query(max_length=100)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    cursor: Annotated[int | None, Query(ge=1)] = None,
) -> Page[AuditEventOut]:
    page = list_events(session, action=action, limit=limit, cursor=cursor)
    return Page[AuditEventOut](
        items=[AuditEventOut.model_validate(e) for e in page.items], next_cursor=page.next_cursor
    )


@router.get("/audit-events/verify")
def verify_audit_chain(_: AuditDep, session: DbDep) -> dict[str, Any]:
    result = verify_chain(session)
    return {"ok": result.ok, "checked": result.checked, "first_bad_id": result.first_bad_id}


@router.get("/overview")
def overview(_: ReaderDep, session: DbDep) -> OverviewOut:
    result = OverviewService(session).read()
    runs = [ToolRunCount(tool=tool, status=status, runs=count) for tool, status, count in result.tool_runs]
    return OverviewOut(**{**vars(result), "tool_runs": runs})


@router.get("/system/execution")
def execution_status(principal: ReaderDep, state: StateDep) -> ExecutionOut:
    sandbox = state.sandbox.runtime_status()
    return ExecutionOut(
        tier="T1 Windows-native development" if IS_WINDOWS else "development (non-Windows)",
        sandbox_runtime=sandbox.runtime,
        isolated_execution_available=sandbox.available,
        reason=sandbox.reason,
        engines=[EngineOut(**vars(e)) for e in engine_statuses(state.sandbox)],
        platform=platform_summary() if Permission.SYSTEM_DETAILS in principal.permissions else None,
    )
