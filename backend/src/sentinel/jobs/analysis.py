"""Analysis job types.

- ``analysis.builtin`` (core): the built-in lexical engine over one stored snapshot, in the limited process.
- ``analysis.external`` (exec): Slither in the isolated runner (ADR-045). Where it cannot run, submission ends BLOCKED
  with the reason and the snapshot's run history says TOOL_UNAVAILABLE.
- ``analysis.health_check`` (core): ask an engine for its version.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any, Literal

from procrastinate import App
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from sentinel.analysis.adapters import ASSESSMENT, SLITHER
from sentinel.analysis.external import command_for, not_runnable, run_slither
from sentinel.analysis.lexical import ENGINE_ID, ENGINE_VERSION
from sentinel.analysis.service import AnalysisService, RunOutcome, engine_health, run_builtin
from sentinel.compliance.policy import UsageMode
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import Job, ToolRun
from sentinel.db.session import transaction
from sentinel.jobs.context import JobAbortedError, JobContext
from sentinel.jobs.findings import request_ingestion
from sentinel.jobs.service import JobService
from sentinel.jobs.types import JobType, register
from sentinel.sandbox.runner import SandboxRunner, build_sandbox_runner

Engine = Literal["sentinel-lexical", "slither"]


class AnalysisInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    snapshot_id: uuid.UUID


class HealthCheckInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    engine: Engine


@dataclass(frozen=True)
class AnalysisRequest:
    job: Job
    created: bool
    unavailable_run: ToolRun | None  # set when the engine cannot run on this host


def request_analysis(
    session: Session,
    artifacts: FilesystemArtifactStore,
    queue_app: App,
    sandbox: SandboxRunner,
    snapshot_id: uuid.UUID,
    engine: Engine,
    *,
    usage_mode: UsageMode,
    requested_by: uuid.UUID | None,
    correlation_id: str | None,
    key: str | None = None,
    parent_job_id: uuid.UUID | None = None,
) -> AnalysisRequest:
    """Submit an analysis in the caller's transaction. Without ``key`` there is one automatic run per tool version."""
    service = AnalysisService(session, artifacts)
    snapshot = service.snapshot(snapshot_id)  # NOT_FOUND before a job is created
    builtin = engine == ENGINE_ID
    blocked = None if builtin else not_runnable(sandbox, snapshot)
    if builtin:
        version = ENGINE_VERSION
    else:  # the digest names the tools and the release of the compiler
        version = (sandbox.image_digest(command_for(snapshot)[0]) if blocked is None else None) or "auto"
    result = JobService(session, queue_app=queue_app, sandbox=sandbox).submit(
        job_type="analysis.builtin" if builtin else "analysis.external",
        idempotency_key=key or f"analysis:{engine}:{version}:{snapshot_id}",
        payload={"snapshot_id": str(snapshot_id)},
        requested_by=requested_by,
        correlation_id=correlation_id,
        usage_mode=usage_mode,
        actor_type="user" if requested_by else "system",
        parent_job_id=parent_job_id,
        blocked=blocked,
    )
    unavailable = None
    if result.created and result.job.state == "BLOCKED":
        unavailable = service.record_unavailable(
            snapshot_id,
            engine,
            job_id=result.job.id,
            usage_mode=usage_mode,
            reason=result.job.blocked_reason or "blocked",
            error_class=ErrorClass(result.job.error_class or ErrorClass.SANDBOX_UNAVAILABLE),
        )
    return AnalysisRequest(result.job, result.created, unavailable)


def analysis_builtin(ctx: JobContext, payload: AnalysisInput) -> dict[str, Any]:
    from sentinel.jobs.executor import get_runtime

    artifacts = FilesystemArtifactStore(get_runtime().settings.artifact_root)
    outcome = run_builtin(
        ctx.factory, artifacts, payload.snapshot_id, job_id=ctx.job_id, usage_mode=ctx.usage_mode,
        should_abort=ctx.should_abort,
    )  # fmt: skip
    return _finished(ctx, outcome, ENGINE_ID)


def analysis_external(ctx: JobContext, payload: AnalysisInput) -> dict[str, Any]:
    from sentinel.jobs.executor import get_runtime

    settings = get_runtime().settings
    outcome = run_slither(
        ctx.factory, FilesystemArtifactStore(settings.artifact_root), payload.snapshot_id, job_id=ctx.job_id,
        usage_mode=ctx.usage_mode, sandbox=build_sandbox_runner(settings), should_abort=ctx.should_abort,
    )  # fmt: skip
    return _finished(ctx, outcome, SLITHER)


def _finished(ctx: JobContext, outcome: RunOutcome, engine: str) -> dict[str, Any]:
    """How a run's end becomes the job's end. Warnings go on to the findings."""
    from sentinel.jobs.executor import get_runtime

    if outcome.status == "CANCELLED":
        raise JobAbortedError
    if outcome.status not in ("COMPLETED", "COMPLETED_WITH_ERRORS"):
        raise SentinelError(outcome.error_class or ErrorClass.PERMANENT, f"tool run {outcome.run_id}: {outcome.reason}")
    if outcome.reason:
        ctx.record_gap(outcome.reason)
    runtime = get_runtime()
    with transaction(ctx.factory) as session:
        run = AnalysisService(session, FilesystemArtifactStore(runtime.settings.artifact_root)).run(outcome.run_id)
        ingestion = request_ingestion(
            session, runtime.settings, runtime.queue_app, outcome.run_id,
            usage_mode=ctx.usage_mode,  # type: ignore[arg-type]
            parent_job_id=ctx.job_id, correlation_id=ctx.correlation_id,
        )  # fmt: skip
        return {
            "tool_run_id": str(outcome.run_id),
            "engine": engine,
            "engine_version": run.tool_version,
            "status": outcome.status,
            "reused": outcome.reused,
            "warnings": outcome.warnings,
            "assessment": ASSESSMENT,
            "finding_ingest_job_id": str(ingestion.job.id),
        }


def analysis_health_check(ctx: JobContext, payload: HealthCheckInput) -> dict[str, Any]:
    from sentinel.jobs.executor import get_runtime

    return engine_health(payload.engine, build_sandbox_runner(get_runtime().settings))


ANALYSIS_BUILTIN = register(
    JobType(
        name="analysis.builtin",
        input_model=AnalysisInput,
        handler=analysis_builtin,
        queue="core",
        max_attempts=2,
        timeout_seconds=120,
        component_id="internal:lexical-analyzer",
    )
)
ANALYSIS_EXTERNAL = register(
    JobType(
        name="analysis.external",
        input_model=AnalysisInput,
        handler=analysis_external,
        queue="exec",
        max_attempts=1,
        timeout_seconds=1200,
        component_id="tool:slither",
    )
)
ANALYSIS_HEALTH_CHECK = register(
    JobType(
        name="analysis.health_check",
        input_model=HealthCheckInput,
        handler=analysis_health_check,
        queue="core",
        max_attempts=1,
        timeout_seconds=60,
        component_id="internal:lexical-analyzer",
    )
)
