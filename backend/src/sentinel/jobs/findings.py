"""Finding job: ``finding.ingest`` (core) normalizes the warnings of one completed tool run.

``request_ingestion`` is called wherever a run completes. The key contains the rule-table revision, so a run can be
processed again after the table changed. That recomputes the review order; existing findings and links never change.
"""

from __future__ import annotations

import uuid
from typing import Any

from procrastinate import App
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from sentinel.compliance.policy import UsageMode
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.config import Settings
from sentinel.db.session import transaction
from sentinel.findings.ingest import FindingStore
from sentinel.findings.rules import load_finding_rules
from sentinel.jobs.context import JobContext
from sentinel.jobs.service import JobService, SubmitResult
from sentinel.jobs.types import JobType, register
from sentinel.sandbox.runner import build_sandbox_runner


class IngestInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool_run_id: uuid.UUID


def request_ingestion(
    session: Session, settings: Settings, queue_app: App, run_id: uuid.UUID, *, usage_mode: UsageMode,
    parent_job_id: uuid.UUID | None = None, correlation_id: str | None = None,
) -> SubmitResult:  # fmt: skip
    revision = load_finding_rules(settings.finding_rules_path).revision
    return JobService(session, queue_app=queue_app, sandbox=build_sandbox_runner(settings)).submit(
        job_type="finding.ingest",
        idempotency_key=f"finding-ingest:{revision}:{run_id}",
        payload={"tool_run_id": str(run_id)},
        requested_by=None,
        correlation_id=correlation_id,
        usage_mode=usage_mode,
        actor_type="system",
        parent_job_id=parent_job_id,
    )


def finding_ingest(ctx: JobContext, payload: IngestInput) -> dict[str, Any]:
    from sentinel.jobs.executor import get_runtime

    settings = get_runtime().settings
    with transaction(ctx.factory) as session:
        store = FindingStore(
            session, FilesystemArtifactStore(settings.artifact_root), load_finding_rules(settings.finding_rules_path)
        )
        report = store.ingest(payload.tool_run_id)
    return {
        "tool_run_id": str(report.run_id),
        "snapshot_id": str(report.snapshot_id),
        "warnings": report.warnings,
        "linked": report.linked,
        "findings_created": report.created,
    }


FINDING_INGEST = register(
    JobType(
        name="finding.ingest",
        input_model=IngestInput,
        handler=finding_ingest,
        queue="core",
        max_attempts=3,
        timeout_seconds=300,
        component_id="internal:finding-intelligence",
    )
)
