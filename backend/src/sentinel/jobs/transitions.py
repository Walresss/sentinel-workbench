"""The only place job state changes: validates the transition and writes a ``job_event`` row."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy.orm import Session

from sentinel.db.models import Job, JobEvent
from sentinel.db.repositories import JobRepository
from sentinel.jobs.types import TERMINAL, JobState, can_transition


class IllegalTransitionError(RuntimeError):
    pass


def record_created(session: Session, job: Job, reason: str) -> None:
    JobRepository(session).add_event(
        JobEvent(job_id=job.id, attempt_no=job.attempt_count, from_state=None, to_state=job.state, reason=reason)
    )


def transition(
    session: Session,
    job: Job,
    dst: JobState,
    reason: str,
    *,
    worker_id: str | None = None,
    error_class: str | None = None,
    duration_ms: int | None = None,
) -> None:
    src = JobState(job.state)
    if not can_transition(src, dst):
        raise IllegalTransitionError(f"job {job.id}: {src} -> {dst} is not allowed")
    now = datetime.now(UTC)
    job.state = dst.value
    job.updated_at = now
    if dst in TERMINAL:
        job.finished_at = now
    JobRepository(session).add_event(
        JobEvent(
            job_id=job.id,
            attempt_no=job.attempt_count,
            from_state=src.value,
            to_state=dst.value,
            worker_id=worker_id,
            error_class=error_class,
            reason=reason[:500],
            duration_ms=duration_ms,
        )
    )
