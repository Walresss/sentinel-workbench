"""JobService: submission (idempotent, policy-gated, transactional enqueue), cancellation and queries."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from procrastinate import App
from pydantic import ValidationError
from sqlalchemy.orm import Session

from sentinel.audit import service as audit
from sentinel.compliance.policy import PolicyEngine, UsageMode
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.ids import uuid7
from sentinel.db.models import Job, JobEvent
from sentinel.db.repositories import JobRepository, Page
from sentinel.jobs.queue import defer_in_transaction, driver_connection
from sentinel.jobs.transitions import record_created, transition
from sentinel.jobs.types import TERMINAL, JobState, get_job_type
from sentinel.sandbox import SandboxRunner

_KEY_RE = re.compile(r"^[A-Za-z0-9:._@/-]{1,200}$")


@dataclass(frozen=True)
class SubmitResult:
    job: Job
    created: bool


def _summarize_validation(error: ValidationError) -> str:
    parts = [f"{'.'.join(str(p) for p in e['loc']) or 'input'}: {e['msg']}" for e in error.errors()[:5]]
    return "invalid job input: " + "; ".join(parts)


class JobService:
    def __init__(self, session: Session, *, queue_app: App, sandbox: SandboxRunner) -> None:
        self._s = session
        self._jobs = JobRepository(session)
        self._app = queue_app
        self._sandbox = sandbox

    def next_key(self, job_type: str, field: str, value: str) -> str:
        """Key for the next job about one object, for jobs that cost money. Refused while the last one is still open;
        two requests at the same moment get the same key and so the same job."""
        states = self._jobs.states_about(job_type, field, value)
        if any(JobState(state) not in TERMINAL for state in states):
            raise SentinelError(ErrorClass.CONFLICT, "such a job is already waiting or running")
        return f"api:{job_type}:{value}:{len(states)}"

    def submit(
        self,
        *,
        job_type: str,
        idempotency_key: str,
        payload: dict[str, Any],
        requested_by: uuid.UUID | None,
        correlation_id: str | None,
        usage_mode: UsageMode,
        priority: int = 0,
        actor_type: audit.ActorType = "user",
        campaign_id: uuid.UUID | None = None,
        parent_job_id: uuid.UUID | None = None,
        blocked: tuple[ErrorClass, str] | None = None,
    ) -> SubmitResult:
        """``blocked``: the caller's own gate (e.g. scope) already said no; the job is recorded and never queued."""
        jt = get_job_type(job_type)
        if jt is None:
            raise SentinelError(ErrorClass.INVALID_INPUT, f"unknown job type {job_type!r}")
        if not _KEY_RE.fullmatch(idempotency_key):
            raise SentinelError(ErrorClass.INVALID_INPUT, "invalid idempotency key")
        try:
            normalized = jt.input_model.model_validate(payload).model_dump(mode="json")
        except ValidationError as exc:
            raise SentinelError(ErrorClass.INVALID_INPUT, _summarize_validation(exc)) from None

        new_id = self._jobs.insert_if_absent(
            {
                "id": uuid7(),
                "job_type": job_type,
                "idempotency_key": idempotency_key,
                "state": JobState.PENDING.value,
                "pool": jt.queue,
                "priority": priority,
                "input": normalized,
                "max_attempts": jt.max_attempts,
                "timeout_seconds": jt.timeout_seconds,
                "requested_by": requested_by,
                "correlation_id": correlation_id,
                "usage_mode": usage_mode,
                "campaign_id": campaign_id,
                "parent_job_id": parent_job_id,
            }
        )
        if new_id is None:
            existing = self._jobs.get_by_key(job_type, idempotency_key)
            if existing is None:  # pragma: no cover - conflict row vanished (cannot happen inside one transaction)
                raise SentinelError(ErrorClass.CONFLICT, "concurrent submission; retry")
            if existing.input != normalized:
                raise SentinelError(ErrorClass.CONFLICT, "idempotency key already used with a different input")
            return SubmitResult(existing, created=False)

        job = self._jobs.get(new_id)
        if job is None:  # pragma: no cover - just inserted in this transaction
            raise SentinelError(ErrorClass.PERMANENT, "job vanished after insert")
        record_created(self._s, job, "submitted")
        audit.record(
            self._s,
            actor_type=actor_type,
            actor_id=requested_by,
            action="job.submitted",
            object_type="job",
            object_id=str(job.id),
            details={"job_type": job_type, "usage_mode": usage_mode},
        )

        policy = PolicyEngine(self._s)
        decision = policy.evaluate(jt.component_id, usage_mode, jt.purpose)
        sandbox_status = self._sandbox.runtime_status()
        if not decision.allowed:
            self._block(job, ErrorClass.POLICY_BLOCKED, decision.reason)
            audit.record(
                self._s,
                actor_type="system",
                actor_id=None,
                action="policy.denied",
                object_type="compliance_component",
                object_id=jt.component_id,
                details={"job_id": str(job.id), "usage_mode": usage_mode, "reason": decision.reason},
            )
        elif blocked is not None:
            self._block(job, *blocked)
        elif jt.queue == "exec" and not sandbox_status.available:
            self._block(job, ErrorClass.SANDBOX_UNAVAILABLE, sandbox_status.reason)
        else:
            defer_in_transaction(self._s, self._app, job)
            job.queued_at = datetime.now(UTC)
            transition(self._s, job, JobState.QUEUED, f"deferred to queue '{job.pool}'")
        self._s.flush()
        return SubmitResult(job, created=True)

    def _block(self, job: Job, error_class: ErrorClass, reason: str) -> None:
        job.error_class = error_class.value
        job.blocked_reason = reason
        transition(self._s, job, JobState.BLOCKED, reason, error_class=error_class.value)

    def cancel(self, job_id: uuid.UUID, *, by: uuid.UUID) -> Job:
        job = self._jobs.get_for_update(job_id)
        if job is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "job not found")
        state = JobState(job.state)
        if state in TERMINAL:
            raise SentinelError(ErrorClass.CONFLICT, f"job already finished ({state.value})")
        if state == JobState.CANCELLING:
            return job
        if state == JobState.RUNNING:
            transition(self._s, job, JobState.CANCELLING, "cancellation requested")
        else:  # PENDING, QUEUED, RETRY_WAIT, STALLED
            if job.procrastinate_job_id is not None:
                # Returns False when a worker already picked the transport job; its claim then sees CANCELLED.
                self._app.job_manager.cancel_job_by_id(
                    job.procrastinate_job_id, abort=False, connection=driver_connection(self._s)
                )
            transition(self._s, job, JobState.CANCELLED, "cancelled before execution")
        audit.record(
            self._s,
            actor_type="user",
            actor_id=by,
            action="job.cancel_requested",
            object_type="job",
            object_id=str(job.id),
            details={"from_state": state.value},
        )
        self._s.flush()
        return job

    def get(self, job_id: uuid.UUID) -> tuple[Job, list[JobEvent]]:
        job = self._jobs.get(job_id)
        if job is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "job not found")
        return job, self._jobs.events(job_id)

    def list_jobs(
        self, *, state: str | None = None, job_type: str | None = None, limit: int = 50, cursor: uuid.UUID | None = None
    ) -> Page[Job]:
        return self._jobs.page(state=state, job_type=job_type, limit=limit, cursor=cursor)
