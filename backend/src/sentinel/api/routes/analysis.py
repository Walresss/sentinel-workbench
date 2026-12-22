"""/api/v1 analysis endpoints: request an analysis of a stored snapshot, read runs, warnings and raw output.

Warnings are raw tool output. They are labelled ``unvalidated_tool_warning`` and are not findings."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, field_serializer

from sentinel.analysis.adapters import ASSESSMENT
from sentinel.analysis.service import AnalysisService
from sentinel.api.deps import DbDep, StateDep, require
from sentinel.api.schemas import JobOut, Page
from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal
from sentinel.core.evm import to_checksum
from sentinel.core.ids import uuid7
from sentinel.core.logging import correlation_id_var
from sentinel.jobs.analysis import Engine, request_analysis
from sentinel.jobs.service import JobService

router = APIRouter(prefix="/api/v1", tags=["analysis"])
ReaderDep = Annotated[Principal, Depends(require(Permission.READ))]
CreatorDep = Annotated[Principal, Depends(require(Permission.JOB_CREATE))]


class AnalysisIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    engine: Engine = "sentinel-lexical"


class ToolRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    job_id: uuid.UUID
    snapshot_id: uuid.UUID
    input_bundle_sha256: bytes
    tool: str
    tool_version: str | None
    image_digest: str | None  # identifies the exact files of a pinned tool
    profile_id: str
    isolation: str
    limits: dict[str, Any]
    argv: list[str]
    status: str
    status_reason: str
    error_class: str | None
    exit_code: int | None
    duration_ms: int | None
    cpu_seconds: float | None
    max_rss_bytes: int | None
    output_truncated: bool
    has_raw_output: bool = False
    finding_count: int
    assessment: str = ASSESSMENT
    started_at: datetime
    finished_at: datetime | None

    @field_serializer("input_bundle_sha256")
    def _sha(self, value: bytes) -> str:
        return value.hex()


class ToolWarningOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    tool_run_id: uuid.UUID
    detector_id: str
    category: str
    title: str
    description: str
    tool_severity: str
    tool_confidence: str
    locations: list[dict[str, Any]]
    excerpt: str
    fingerprint: bytes
    assessment: str = ASSESSMENT

    @field_serializer("fingerprint")
    def _hex(self, value: bytes) -> str:
        return value.hex()


class ToolRunRowOut(BaseModel):
    run: ToolRunOut
    contract_id: uuid.UUID
    chain_id: int
    address: str


class AnalysisRequestOut(BaseModel):
    job: JobOut
    unavailable_run: ToolRunOut | None  # why the engine cannot run on this host, if it cannot


def _service(state: StateDep, session: DbDep) -> AnalysisService:
    return AnalysisService(session, state.artifacts)


ServiceDep = Annotated[AnalysisService, Depends(_service)]


def _run_out(row: Any) -> ToolRunOut:
    out = ToolRunOut.model_validate(row)
    out.has_raw_output = row.stdout_artifact_id is not None
    return out


@router.post("/snapshots/{snapshot_id}/analyses", status_code=201)
def request(
    snapshot_id: uuid.UUID, body: AnalysisIn, principal: CreatorDep, state: StateDep, session: DbDep
) -> AnalysisRequestOut:
    result = request_analysis(
        session, state.artifacts, state.queue_app, state.sandbox, snapshot_id, body.engine,
        usage_mode=state.settings.usage_mode, requested_by=principal.user_id, correlation_id=correlation_id_var.get(),
        key=f"api:analysis:{uuid7()}",
    )  # fmt: skip
    session.commit()
    unavailable = _run_out(result.unavailable_run) if result.unavailable_run else None
    return AnalysisRequestOut(job=JobOut.model_validate(result.job), unavailable_run=unavailable)


@router.get("/snapshots/{snapshot_id}/tool-runs")
def list_runs(snapshot_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> list[ToolRunOut]:
    return [_run_out(r) for r in service.runs(snapshot_id)]


@router.get("/tool-runs")
def list_all_runs(
    _: ReaderDep,
    service: ServiceDep,
    tool: Annotated[str | None, Query(max_length=60)] = None,
    status: Annotated[str | None, Query(pattern=r"^[A-Z_]{3,40}$")] = None,
    job_id: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: uuid.UUID | None = None,
) -> Page[ToolRunRowOut]:
    page = service.page(tool=tool, status=status, job_id=job_id, limit=limit, cursor=cursor)
    rows = [
        ToolRunRowOut(
            run=_run_out(run),
            contract_id=contract.id,
            chain_id=contract.chain_id,
            address=to_checksum(contract.address),
        )
        for run, contract in page.items
    ]
    return Page[ToolRunRowOut](items=rows, next_cursor=page.next_cursor)


@router.get("/tool-runs/{run_id}")
def get_run(run_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> ToolRunOut:
    return _run_out(service.run(run_id))


@router.get("/tool-runs/{run_id}/warnings")
def list_warnings(
    run_id: uuid.UUID,
    _: ReaderDep,
    service: ServiceDep,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    cursor: uuid.UUID | None = None,
) -> Page[ToolWarningOut]:
    page = service.warnings(run_id, limit=limit, cursor=cursor)
    items = [ToolWarningOut.model_validate(w) for w in page.items]
    return Page[ToolWarningOut](items=items, next_cursor=page.next_cursor)


@router.get("/tool-runs/{run_id}/raw", response_class=Response)
def raw_output(run_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> Response:
    headers = {
        "Content-Disposition": f'attachment; filename="tool-run-{run_id}.json"',
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
    }
    return Response(service.raw_output(run_id), media_type="application/json", headers=headers)


@router.post("/analyzers/{engine}/health-checks", status_code=201)
def health_check(engine: Engine, principal: CreatorDep, state: StateDep, session: DbDep) -> JobOut:
    result = JobService(session, queue_app=state.queue_app, sandbox=state.sandbox).submit(
        job_type="analysis.health_check",
        idempotency_key=f"api:analyzer-health:{uuid7()}",
        payload={"engine": engine},
        requested_by=principal.user_id,
        correlation_id=correlation_id_var.get(),
        usage_mode=state.settings.usage_mode,
    )
    session.commit()
    return JobOut.model_validate(result.job)
