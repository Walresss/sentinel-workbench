"""Worker-side execution wrapper: claim -> run handler with heartbeat and time limit -> record outcome.

Handlers are synchronous and run in a thread. A thread cannot be killed: on timeout the job is recorded as
TIMED_OUT and the handler's ``ctx.should_abort()`` turns true so cooperative handlers stop. Hard isolation of
long-running work (process kill) is the sandbox's job on the Linux tier (ADR-034).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from procrastinate import App
from pydantic import BaseModel
from sqlalchemy.orm import Session, sessionmaker

from sentinel.core.config import Settings
from sentinel.core.errors import BLOCKING, RETRYABLE, ErrorClass, SentinelError
from sentinel.core.logging import correlation_id_var, job_id_var
from sentinel.db.repositories import JobRepository
from sentinel.db.session import transaction
from sentinel.jobs.context import JobAbortedError, JobContext, beat
from sentinel.jobs.queue import defer_in_transaction
from sentinel.jobs.transitions import transition
from sentinel.jobs.types import JobState, backoff_seconds, get_job_type

logger = logging.getLogger("sentinel.jobs")


@dataclass(frozen=True)
class Claim:
    job_id: uuid.UUID
    procrastinate_job_id: int
    job_type: str
    payload: dict[str, Any]
    attempt_no: int
    timeout_seconds: int
    correlation_id: str | None
    usage_mode: str


@dataclass(frozen=True)
class Outcome:
    kind: str  # success | failure | aborted | timed_out
    result: dict[str, Any] | None = None
    error_class: ErrorClass | None = None
    message: str | None = None
    retry_after: float | None = None
    gaps: list[str] = field(default_factory=list)


@dataclass
class WorkerRuntime:
    settings: Settings
    factory: sessionmaker[Session]
    queue_app: App


_runtime: WorkerRuntime | None = None


def set_runtime(runtime: WorkerRuntime | None) -> None:
    global _runtime  # process-wide worker wiring, set once at worker start
    _runtime = runtime


def get_runtime() -> WorkerRuntime:
    if _runtime is None:
        raise RuntimeError("worker runtime not initialised (start the worker with `python -m sentinel.worker`)")
    return _runtime


def claim_job(
    factory: sessionmaker[Session], job_id: uuid.UUID, procrastinate_job_id: int, worker: str
) -> Claim | None:
    with transaction(factory) as session:
        job = JobRepository(session).get_for_update(job_id)
        if job is None:
            logger.warning("transport job for unknown job id", extra={"procrastinate_job_id": procrastinate_job_id})
            return None
        if job.procrastinate_job_id != procrastinate_job_id:
            logger.info("stale transport job ignored", extra={"procrastinate_job_id": procrastinate_job_id})
            return None
        if job.state == JobState.RETRY_WAIT.value:
            transition(session, job, JobState.QUEUED, "backoff elapsed", worker_id=worker)
        if job.state != JobState.QUEUED.value:
            logger.info("job not runnable", extra={"state": job.state})
            return None
        now = datetime.now(UTC)
        job.attempt_count += 1
        job.started_at = job.started_at or now
        job.heartbeat_at = now
        job.next_attempt_at = None
        transition(session, job, JobState.RUNNING, f"picked up (attempt {job.attempt_count})", worker_id=worker)
        return Claim(
            job_id=job.id,
            procrastinate_job_id=procrastinate_job_id,
            job_type=job.job_type,
            payload=dict(job.input),
            attempt_no=job.attempt_count,
            timeout_seconds=job.timeout_seconds,
            correlation_id=job.correlation_id,
            usage_mode=job.usage_mode,
        )


def finish_job(runtime: WorkerRuntime, claim: Claim, outcome: Outcome, worker: str, duration_ms: int) -> str:
    settings = runtime.settings
    with transaction(runtime.factory) as session:
        job = JobRepository(session).get_for_update(claim.job_id)
        if job is None:  # pragma: no cover - jobs are never deleted while running
            return "MISSING"
        if job.procrastinate_job_id != claim.procrastinate_job_id or job.state not in (
            JobState.RUNNING.value,
            JobState.CANCELLING.value,
        ):
            logger.warning("outcome discarded: job was recovered or changed meanwhile", extra={"state": job.state})
            return job.state
        cancelling = job.state == JobState.CANCELLING.value
        kw: dict[str, Any] = {"worker_id": worker, "duration_ms": duration_ms}

        if outcome.kind == "success":
            job.result = {"output": outcome.result, "gaps": outcome.gaps}
            job.error_class = job.error_message = None
            transition(session, job, JobState.SUCCEEDED, "completed", **kw)
        elif outcome.kind == "aborted":
            transition(session, job, JobState.CANCELLED, "cancellation acknowledged by task", **kw)
        elif outcome.kind == "timed_out":
            job.error_class, job.error_message = ErrorClass.TIMED_OUT.value, outcome.message
            transition(session, job, JobState.TIMED_OUT, outcome.message or "time limit", error_class="TIMED_OUT", **kw)
        else:
            error_class = outcome.error_class or ErrorClass.PERMANENT
            job.error_class, job.error_message = error_class.value, outcome.message
            reason = f"{error_class.value}: {outcome.message}"
            if cancelling:
                transition(session, job, JobState.CANCELLED, f"cancelled; last attempt ended {reason}", **kw)
            elif error_class in BLOCKING:
                job.blocked_reason = outcome.message
                transition(session, job, JobState.BLOCKED, reason, error_class=error_class.value, **kw)
            elif error_class in RETRYABLE and job.attempt_count < job.max_attempts:
                delay = backoff_seconds(
                    job.attempt_count,
                    base=settings.job_retry_base_seconds,
                    cap=settings.job_retry_cap_seconds,
                    retry_after=outcome.retry_after,
                )
                job.next_attempt_at = datetime.now(UTC) + timedelta(seconds=delay)
                transition(
                    session,
                    job,
                    JobState.RETRY_WAIT,
                    f"{reason}; retry in {delay:.1f}s",
                    error_class=error_class.value,
                    **kw,
                )
                defer_in_transaction(session, runtime.queue_app, job, schedule_at=job.next_attempt_at)
            elif error_class == ErrorClass.TIMED_OUT:
                transition(session, job, JobState.TIMED_OUT, reason, error_class=error_class.value, **kw)
            else:
                suffix = " (attempts exhausted)" if error_class in RETRYABLE else ""
                transition(session, job, JobState.FAILED, reason + suffix, error_class=error_class.value, **kw)
        return job.state


async def _heartbeat_loop(runtime: WorkerRuntime, claim: Claim) -> None:
    while True:
        await asyncio.sleep(runtime.settings.worker_heartbeat_seconds)
        try:
            await asyncio.to_thread(beat, runtime.factory, claim.job_id, claim.procrastinate_job_id)
        except Exception:
            logger.exception("heartbeat failed")


async def execute_job(*, job_id: str, procrastinate_job_id: int | None, worker_name: str | None) -> None:
    runtime = get_runtime()
    worker = worker_name or runtime.settings.worker_name
    if procrastinate_job_id is None:
        return
    claim = await asyncio.to_thread(claim_job, runtime.factory, uuid.UUID(job_id), procrastinate_job_id, worker)
    if claim is None:
        return
    tokens = (correlation_id_var.set(claim.correlation_id), job_id_var.set(str(claim.job_id)))
    ctx = JobContext(
        factory=runtime.factory,
        job_id=claim.job_id,
        procrastinate_job_id=claim.procrastinate_job_id,
        attempt_no=claim.attempt_no,
        correlation_id=claim.correlation_id,
        usage_mode=claim.usage_mode,
    )
    heartbeat = asyncio.create_task(_heartbeat_loop(runtime, claim))
    started = time.monotonic()
    try:
        outcome = await _run_handler(ctx, claim)
    finally:
        heartbeat.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await heartbeat
    duration_ms = int((time.monotonic() - started) * 1000)
    state = await asyncio.to_thread(finish_job, runtime, claim, outcome, worker, duration_ms)
    logger.info("job finished", extra={"job_type": claim.job_type, "state": state, "duration_ms": duration_ms})
    correlation_id_var.reset(tokens[0])
    job_id_var.reset(tokens[1])


async def _run_handler(ctx: JobContext, claim: Claim) -> Outcome:
    jt = get_job_type(claim.job_type)
    if jt is None:
        return Outcome("failure", error_class=ErrorClass.PERMANENT, message=f"unknown job type {claim.job_type!r}")
    try:
        parsed = jt.input_model.model_validate(claim.payload)
        result = await asyncio.wait_for(asyncio.to_thread(jt.handler, ctx, parsed), timeout=claim.timeout_seconds)
    except TimeoutError:
        ctx.mark_expired()
        return Outcome("timed_out", message=f"exceeded the {claim.timeout_seconds}s time limit")
    except JobAbortedError:
        return Outcome("aborted")
    except SentinelError as exc:
        return Outcome("failure", error_class=exc.error_class, message=exc.safe_message, retry_after=exc.retry_after_s)
    except Exception:
        logger.exception("unexpected error in task handler")
        return Outcome("failure", error_class=ErrorClass.PERMANENT, message="unexpected error in task (see worker log)")
    output = result.model_dump(mode="json") if isinstance(result, BaseModel) else dict(result)
    return Outcome("success", result=output, gaps=list(ctx.gaps))


async def run_recovery() -> None:
    from sentinel.jobs.recovery import recover

    runtime = get_runtime()

    def _run() -> None:
        with transaction(runtime.factory) as session:
            report = recover(session, settings=runtime.settings, queue_app=runtime.queue_app)
        if report.total:
            logger.warning("stalled-job recovery acted", extra=report.as_dict())

    await asyncio.to_thread(_run)
