"""Stalled-job recovery. Procrastinate does not retry jobs of a dead worker by itself.

On the Windows development tier this is also how an interrupted worker is handled: Procrastinate has no graceful
shutdown on Windows (KL-034), so stopping the worker can leave a job RUNNING with no heartbeat.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from procrastinate import App
from sqlalchemy.orm import Session

from sentinel.audit import service as audit
from sentinel.core.config import Settings
from sentinel.db.repositories import JobRepository
from sentinel.jobs.queue import close_transport_job, defer_in_transaction
from sentinel.jobs.transitions import transition
from sentinel.jobs.types import JobState


@dataclass
class RecoveryReport:
    requeued: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    cancelled: list[str] = field(default_factory=list)
    redeferred: list[str] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.requeued) + len(self.failed) + len(self.cancelled) + len(self.redeferred)

    def as_dict(self) -> dict[str, list[str]]:
        return {
            "requeued": self.requeued,
            "failed": self.failed,
            "cancelled": self.cancelled,
            "redeferred": self.redeferred,
        }


def recover(session: Session, *, settings: Settings, queue_app: App, now: datetime | None = None) -> RecoveryReport:
    now = now or datetime.now(UTC)
    report = RecoveryReport()
    cutoff = now - timedelta(seconds=settings.job_stall_timeout_seconds)

    jobs = JobRepository(session)
    for job in jobs.lock_stale([JobState.RUNNING.value, JobState.CANCELLING.value], cutoff):
        old_transport = job.procrastinate_job_id
        reason = f"no worker heartbeat for >= {settings.job_stall_timeout_seconds}s"
        if job.state == JobState.CANCELLING.value:
            transition(session, job, JobState.CANCELLED, f"{reason} while cancelling")
            report.cancelled.append(str(job.id))
        else:
            transition(session, job, JobState.STALLED, reason)
            if job.attempt_count < job.max_attempts:
                defer_in_transaction(session, queue_app, job)
                job.queued_at = now
                transition(session, job, JobState.QUEUED, "re-queued by stalled-job recovery")
                report.requeued.append(str(job.id))
            else:
                job.error_class = "TRANSIENT"
                job.error_message = "worker lost; retry budget exhausted"
                transition(
                    session, job, JobState.FAILED, "worker lost; retry budget exhausted", error_class="TRANSIENT"
                )
                report.failed.append(str(job.id))
        close_transport_job(session, old_transport)
        audit.record(
            session,
            actor_type="system",
            actor_id=None,
            action="job.recovered",
            object_type="job",
            object_id=str(job.id),
            details={"new_state": job.state},
        )

    orphan_cutoff = now - timedelta(seconds=settings.job_pending_redefer_seconds)
    for job in jobs.lock_created_before(JobState.PENDING.value, orphan_cutoff):
        defer_in_transaction(session, queue_app, job)
        job.queued_at = now
        transition(session, job, JobState.QUEUED, "deferred by recovery (was left PENDING)")
        report.redeferred.append(str(job.id))
    session.flush()
    return report
