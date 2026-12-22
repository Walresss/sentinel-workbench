"""``ai.research`` (one finding) and ``ai.source_review`` (a whole source version): one bounded model run each.

Both run in the pool ``ai`` and are optional by design (ADR-030, ADR-046).

Without a model provider the run is recorded as NOT_CONFIGURED and the job fails with that class; it never invents a
result. No other job depends on this one.
"""

from __future__ import annotations

import uuid
from dataclasses import replace
from decimal import Decimal
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from sentinel.ai.model import build_model_provider
from sentinel.ai.proposals import LABEL
from sentinel.ai.runner import REVIEW_BUDGET, Budget, run_research
from sentinel.ai.tools import SOURCE_REVIEW
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.session import transaction
from sentinel.findings.rules import load_finding_rules
from sentinel.jobs.context import JobContext
from sentinel.jobs.types import JobType, register
from sentinel.secrets import build_secret_provider

Task = Literal["finding_review", "pattern_review", "correlation", "test_proposal"]
_ERRORS = {
    "NOT_CONFIGURED": ErrorClass.NOT_CONFIGURED,
    "BLOCKED_BY_POLICY": ErrorClass.POLICY_BLOCKED,
    "BUDGET_EXHAUSTED": ErrorClass.BUDGET_EXHAUSTED,
    "FAILED": ErrorClass.PERMANENT,
}


class ResearchInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding_id: uuid.UUID
    task: Task
    sender_confirmed: bool = False  # the requesting user confirmed the right to send this source to the provider


class SourceReviewInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    snapshot_id: uuid.UUID
    sender_confirmed: bool = False


def ai_research(ctx: JobContext, payload: ResearchInput) -> dict[str, Any]:
    return _run(ctx, Budget(), payload.finding_id, None, payload.task, payload.sender_confirmed)


def ai_source_review(ctx: JobContext, payload: SourceReviewInput) -> dict[str, Any]:
    return _run(ctx, REVIEW_BUDGET, None, payload.snapshot_id, SOURCE_REVIEW, payload.sender_confirmed)


def _run(
    ctx: JobContext,
    budget: Budget,
    finding_id: uuid.UUID | None,
    snapshot_id: uuid.UUID | None,
    task: str,
    sender_confirmed: bool,
) -> dict[str, Any]:
    from sentinel.jobs.executor import get_runtime

    settings = get_runtime().settings
    with transaction(ctx.factory) as session:
        provider = build_model_provider(session, settings, build_secret_provider(settings))
    result = run_research(
        ctx.factory,
        FilesystemArtifactStore(settings.artifact_root),
        load_finding_rules(settings.finding_rules_path),
        provider,
        finding_id,
        task,
        job_id=ctx.job_id,
        usage_mode=ctx.usage_mode,  # type: ignore[arg-type]
        snapshot_id=snapshot_id,
        sender_confirmed=sender_confirmed,
        budget=replace(
            budget,
            usd=min(budget.usd, Decimal(str(settings.ai_run_limit_usd)))
            if finding_id
            else Decimal(str(settings.ai_run_limit_usd)),
            daily_usd=Decimal(str(settings.ai_daily_limit_usd)),
        ),
        should_abort=ctx.should_abort,
    )
    if result.status in _ERRORS:
        raise SentinelError(_ERRORS[result.status], f"AI run {result.run_id}: {result.reason}")
    return {
        "ai_run_id": str(result.run_id),
        "status": result.status,
        "proposals": result.proposals,
        "passed_verifier": result.passed,
        "label": LABEL,
    }


AI_RESEARCH = register(
    JobType(
        name="ai.research",
        input_model=ResearchInput,
        handler=ai_research,
        queue="ai",
        max_attempts=1,
        timeout_seconds=2700,
        component_id="internal:ai-research-layer",
        purpose="ai_processing",
    )
)

AI_SOURCE_REVIEW = register(
    JobType(
        name="ai.source_review",
        input_model=SourceReviewInput,
        handler=ai_source_review,
        queue="ai",
        max_attempts=1,
        timeout_seconds=4500,
        component_id="internal:ai-research-layer",
        purpose="ai_processing",
    )
)
