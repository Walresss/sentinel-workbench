"""/api/v1/jobs: query, cancel, and two job-creating endpoints (HTTP mapping only)."""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, Query, Response

from sentinel.api.deps import DbDep, StateDep, require
from sentinel.api.schemas import JobDetailOut, JobEventOut, JobOut, Page
from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal
from sentinel.core.ids import uuid7
from sentinel.core.logging import correlation_id_var
from sentinel.jobs.builtin import DemoEchoInput, LexicalScanInput
from sentinel.jobs.service import JobService

router = APIRouter(prefix="/api/v1/jobs", tags=["jobs"])
ReaderDep = Annotated[Principal, Depends(require(Permission.READ))]
CreatorDep = Annotated[Principal, Depends(require(Permission.JOB_CREATE))]
CancelDep = Annotated[Principal, Depends(require(Permission.JOB_CANCEL))]
IdemHeader = Annotated[str | None, Header(alias="Idempotency-Key", max_length=200)]


def _service(state: StateDep, session: DbDep) -> JobService:
    return JobService(session, queue_app=state.queue_app, sandbox=state.sandbox)


ServiceDep = Annotated[JobService, Depends(_service)]


@router.get("")
def list_jobs(
    _: ReaderDep,
    jobs: ServiceDep,
    state: Annotated[str | None, Query(max_length=20)] = None,
    job_type: Annotated[str | None, Query(max_length=100)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: uuid.UUID | None = None,
) -> Page[JobOut]:
    page = jobs.list_jobs(state=state, job_type=job_type, limit=limit, cursor=cursor)
    return Page[JobOut](items=[JobOut.model_validate(j) for j in page.items], next_cursor=page.next_cursor)


@router.get("/{job_id}")
def get_job(job_id: uuid.UUID, _: ReaderDep, jobs: ServiceDep) -> JobDetailOut:
    job, events = jobs.get(job_id)
    return JobDetailOut(
        **JobOut.model_validate(job).model_dump(), events=[JobEventOut.model_validate(e) for e in events]
    )


@router.post("/{job_id}/cancel")
def cancel_job(job_id: uuid.UUID, principal: CancelDep, jobs: ServiceDep, session: DbDep) -> JobOut:
    job = jobs.cancel(job_id, by=principal.user_id)
    session.commit()
    return JobOut.model_validate(job)


def _submit(
    jobs: JobService,
    session: DbDep,
    state: StateDep,
    response: Response,
    *,
    job_type: str,
    payload: dict[str, Any],
    key: str | None,
    principal: Principal,
) -> JobOut:
    result = jobs.submit(
        job_type=job_type,
        idempotency_key=f"api:{key}" if key else f"api:{uuid7()}",
        payload=payload,
        requested_by=principal.user_id,
        correlation_id=correlation_id_var.get(),
        usage_mode=state.settings.usage_mode,
    )
    session.commit()
    response.status_code = 201 if result.created else 200
    return JobOut.model_validate(result.job)


@router.post("/demo", status_code=201)
def submit_demo(
    body: DemoEchoInput,
    principal: CreatorDep,
    jobs: ServiceDep,
    state: StateDep,
    session: DbDep,
    response: Response,
    idempotency_key: IdemHeader = None,
) -> JobOut:
    return _submit(
        jobs, session, state, response, job_type="demo.echo", payload=body.model_dump(), key=idempotency_key,
        principal=principal,
    )  # fmt: skip


@router.post("/lexical-scan", status_code=201)
def submit_lexical_scan(
    body: LexicalScanInput,
    principal: CreatorDep,
    jobs: ServiceDep,
    state: StateDep,
    session: DbDep,
    response: Response,
    idempotency_key: IdemHeader = None,
) -> JobOut:
    return _submit(
        jobs, session, state, response, job_type="analysis.lexical_scan", payload=body.model_dump(),
        key=idempotency_key, principal=principal,
    )  # fmt: skip
