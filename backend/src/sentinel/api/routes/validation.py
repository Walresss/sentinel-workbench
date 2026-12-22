"""/api/v1 validation: owned fixtures, local test runs and their evidence (ADR-041).

Every run carries ``live_target: NOT_ASSESSED`` and fixed sentences about what it proves and does not prove."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_serializer

from sentinel.api.deps import DbDep, StateDep, require
from sentinel.api.schemas import Page
from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.ids import uuid7
from sentinel.core.logging import correlation_id_var
from sentinel.jobs.validation import request_validation
from sentinel.validation.evidence import LIVE_TARGET, conclusions
from sentinel.validation.execution import framework_health, tools_digest
from sentinel.validation.fixtures import load_fixtures
from sentinel.validation.project import MAX_TEST_BYTES
from sentinel.validation.service import ValidationService

router = APIRouter(prefix="/api/v1", tags=["validation"])
ReaderDep = Annotated[Principal, Depends(require(Permission.READ))]
RequesterDep = Annotated[Principal, Depends(require(Permission.VALIDATION_REQUEST))]
_NO_NUL = r"^[^\x00]*$"
Line = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=500, pattern=_NO_NUL)]


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class FixtureRunIn(_In):
    kind: Literal["fixture"]
    fixture_id: str = Field(max_length=100)
    finding_id: uuid.UUID | None = None  # why the demonstration is run; the finding does not get its result


class TargetRunIn(_In):
    kind: Literal["target"]
    finding_id: uuid.UUID
    statement: Line  # what test_claim shows if it passes
    preconditions: list[Line] = Field(min_length=1, max_length=20)
    test_source: str | None = Field(default=None, max_length=MAX_TEST_BYTES)
    ai_output_id: uuid.UUID | None = None


RunIn = Annotated[FixtureRunIn | TargetRunIn, Field(discriminator="kind")]


class FixtureOut(_Out):
    id: str
    title: str
    variant: str
    category: str
    taxonomy_refs: list[str]
    statement: str
    preconditions: list[str]
    expected_result: str
    sha256: str
    compiler_version: str


class FixturesOut(BaseModel):
    framework: dict[str, Any]  # whether this host can run them, and why not
    fixtures: list[FixtureOut]


class ValidationRunOut(_Out):
    id: uuid.UUID
    job_id: uuid.UUID
    job_state: str = ""
    subject_kind: str
    fixture_id: str | None
    fixture_sha256: bytes | None
    finding_id: uuid.UUID | None
    validated_finding_id: uuid.UUID | None
    snapshot_id: uuid.UUID | None
    scope_decision_id: uuid.UUID | None
    scope_result: str | None
    test_origin: str
    ai_output_id: uuid.UUID | None
    test_sha256: bytes
    statement: str
    preconditions: list[str]
    framework: str
    framework_version: str | None
    compiler_version: str
    image_digest: str | None
    isolation: str
    argv: list[str]
    limits: dict[str, Any]
    environment: str
    network: str
    broadcast: bool
    expected_result: str | None
    result: str | None  # null until the run ended; the job state shows the progress
    result_reason: str
    live_target: str = LIVE_TARGET
    proves: str = ""
    does_not_prove: list[str] = []
    evidence_artifact_id: uuid.UUID | None
    requested_by: uuid.UUID
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None

    @field_serializer("fixture_sha256", "test_sha256")
    def _hex(self, value: bytes | None) -> str | None:
        return value.hex() if value is not None else None


def _service(state: StateDep, session: DbDep) -> ValidationService:
    return ValidationService(session, state.artifacts)


ServiceDep = Annotated[ValidationService, Depends(_service)]


def _run_out(run: Any, job: Any) -> ValidationRunOut:
    out = ValidationRunOut.model_validate(run)
    out.job_state = job.state
    out.proves, out.does_not_prove = conclusions(run, run.result)
    return out


# --- fixtures and runs ----------------------------------------------------------------------------------------------


@router.get("/validation-fixtures")
def list_fixtures(_: ReaderDep, state: StateDep) -> FixturesOut:
    loaded = load_fixtures(state.settings.validation_fixtures_dir)
    return FixturesOut(
        framework=framework_health(state.sandbox, tools_digest(state.sandbox, state.settings.validation_image_digest)),
        fixtures=[
            FixtureOut(
                **f.spec.model_dump(exclude={"files"}),
                sha256=f.sha256.hex(),
                compiler_version=f.project.compiler_version,
            )
            for f in loaded.values()
        ],
    )


@router.post("/validation-runs", status_code=201)
def request_run(
    body: RunIn, principal: RequesterDep, state: StateDep, session: DbDep, service: ServiceDep
) -> ValidationRunOut:
    """Always recorded. Without permission or without an isolated tier the run is BLOCKED and says why."""
    if isinstance(body, FixtureRunIn):
        fixture = load_fixtures(state.settings.validation_fixtures_dir).get(body.fixture_id)
        if fixture is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "validation fixture not found")
        prepared = service.prepare_fixture(fixture, body.finding_id)
    else:
        prepared = service.prepare_target(**body.model_dump(exclude={"kind"}))
    made = request_validation(
        session,
        state.artifacts,
        state.queue_app,
        state.sandbox,
        state.settings,
        prepared,
        principal=principal,
        key=f"api:validation:{uuid7()}",
        correlation_id=correlation_id_var.get(),
    )
    session.commit()
    return _run_out(made.run, made.job)


@router.get("/validation-runs")
def list_runs(
    _: ReaderDep,
    service: ServiceDep,
    finding_id: uuid.UUID | None = None,
    fixture_id: Annotated[str | None, Query(max_length=100)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: uuid.UUID | None = None,
) -> Page[ValidationRunOut]:
    page = service.page(finding_id=finding_id, fixture_id=fixture_id, limit=limit, cursor=cursor)
    return Page[ValidationRunOut](items=[_run_out(r, j) for r, j in page.items], next_cursor=page.next_cursor)


@router.get("/validation-runs/{run_id}")
def get_run(run_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> ValidationRunOut:
    return _run_out(*service.get(run_id))


@router.get("/validation-runs/{run_id}/evidence", response_class=Response)
def get_evidence(run_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> Response:
    headers = {
        "Content-Disposition": f'attachment; filename="validation-{run_id}.json"',
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
    }
    return Response(service.evidence(run_id), media_type="application/json", headers=headers)
