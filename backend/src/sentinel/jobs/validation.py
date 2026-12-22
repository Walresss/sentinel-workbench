"""Validation job: one local test of an owned fixture or of an authorized target, in the isolated tier.

The job runs on the ``exec`` queue. Where no isolated tier exists, submission ends BLOCKED (SANDBOX_UNAVAILABLE) and
the validation run records that; nothing is executed and no result is invented.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from procrastinate import App
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal, require_user
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import Job, ValidationRun
from sentinel.jobs.context import JobAbortedError, JobContext
from sentinel.jobs.service import JobService
from sentinel.jobs.types import JobType, register
from sentinel.sandbox.runner import SandboxRunner, build_sandbox_runner
from sentinel.scope.gate import ScopeService
from sentinel.validation.evidence import LIVE_TARGET
from sentinel.validation.execution import LIMITS, VERSION_TIMEOUT_S, tools_digest, unavailable
from sentinel.validation.fixtures import load_fixtures
from sentinel.validation.framework import FOUNDRY, Verdict
from sentinel.validation.service import Prepared, ValidationService, run_validation


class ValidationInput(BaseModel):
    """A description only: the handler finds the run, and everything it tests, by the job itself."""

    model_config = ConfigDict(extra="forbid")
    subject: str = Field(min_length=1, max_length=100)
    test_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class ValidationRequest:
    run: ValidationRun
    job: Job


def request_validation(
    session: Session,
    artifacts: FilesystemArtifactStore,
    queue_app: App,
    sandbox: SandboxRunner,
    settings: Settings,
    prepared: Prepared,
    *,
    principal: Principal,
    key: str,
    correlation_id: str | None,
) -> ValidationRequest:
    """Gate, submit and record in the caller's transaction. A refused request is recorded with its reason."""
    by = require_user(session, principal, Permission.VALIDATION_REQUEST)
    # Owned fixtures need no permission of anybody else. Every other subject has a contract and passes the gate.
    scope = ScopeService(session).check(prepared.contract_id, "request") if prepared.contract_id else None
    if scope is None and prepared.fixture is None:
        raise SentinelError(ErrorClass.INVALID_INPUT, "a target needs a contract")
    blocked = unavailable(
        sandbox, tools_digest(sandbox, settings.validation_image_digest),
        owned=prepared.fixture is not None, compiler=prepared.project.compiler_version,
    )  # fmt: skip
    if scope is not None and scope.result != "IN_SCOPE":
        blocked = (ErrorClass.SCOPE_BLOCKED, f"{scope.result}: {scope.reason}")
    result = JobService(session, queue_app=queue_app, sandbox=sandbox).submit(
        job_type="validation.run",
        idempotency_key=key,
        payload={"subject": prepared.subject, "test_sha256": prepared.project.test_sha256.hex()},
        requested_by=by,
        correlation_id=correlation_id,
        usage_mode=settings.usage_mode,
        blocked=blocked,
    )
    if not result.created:
        raise SentinelError(ErrorClass.CONFLICT, "this validation was already requested")
    run = ValidationService(session, artifacts).create(prepared, result.job, by=by, scope=scope)
    return ValidationRequest(run, result.job)


def validation_run(ctx: JobContext, payload: ValidationInput) -> dict[str, Any]:
    from sentinel.jobs.executor import get_runtime

    settings = get_runtime().settings
    sandbox = build_sandbox_runner(settings)
    run_id, verdict = run_validation(
        ctx.factory,
        FilesystemArtifactStore(settings.artifact_root),
        ctx.job_id,
        sandbox=sandbox,
        image_digest=tools_digest(sandbox, settings.validation_image_digest),
        should_abort=ctx.should_abort,
        owned=[fixture.project for fixture in load_fixtures(settings.validation_fixtures_dir).values()],
    )
    return job_output(run_id, verdict)


def job_output(run_id: uuid.UUID, verdict: Verdict) -> dict[str, Any]:
    """How a run's end becomes the job's end: only a run that gave an answer is a success."""
    text = f"validation run {run_id}: {verdict.result}: {verdict.reason}"
    if verdict.result == "CANCELLED":
        raise JobAbortedError
    if verdict.result == "BLOCKED":
        scope = verdict.reason.startswith(ErrorClass.SCOPE_BLOCKED.value)
        raise SentinelError(ErrorClass.SCOPE_BLOCKED if scope else ErrorClass.SANDBOX_UNAVAILABLE, text)
    if verdict.result in ("ERROR", "TIMED_OUT"):
        raise SentinelError(ErrorClass.PERMANENT, text)
    return {
        "validation_run_id": str(run_id),
        "result": verdict.result,
        "reason": verdict.reason,
        "live_target": LIVE_TARGET,
    }


VALIDATION_RUN = register(
    JobType(
        name="validation.run",
        input_model=ValidationInput,
        handler=validation_run,
        queue="exec",
        max_attempts=2,  # the second attempt is only for a worker that died; a recorded failure is final
        timeout_seconds=LIMITS.timeout_s + VERSION_TIMEOUT_S + 120,
        component_id=FOUNDRY.component_id,
    )
)
