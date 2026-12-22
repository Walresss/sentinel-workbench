"""JobService and executor against PostgreSQL, without a worker process: idempotency, policy/sandbox blocking,
transactional enqueue, cancellation, outcome mapping, timeouts and stalled-job recovery."""

from __future__ import annotations

import asyncio
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select, text, update
from sqlalchemy.orm import Session, sessionmaker

from sentinel.compliance.registry import load_registry, sync_registry
from sentinel.core.config import REPO_ROOT, Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import Job, JobEvent
from sentinel.db.session import transaction
from sentinel.jobs.context import JobContext
from sentinel.jobs.executor import WorkerRuntime, _run_handler, claim_job, finish_job
from sentinel.jobs.recovery import recover
from sentinel.jobs.service import JobService
from sentinel.jobs.types import JobType, register
from sentinel.sandbox import DisabledSandboxRunner

pytestmark = pytest.mark.integration
SANDBOX = DisabledSandboxRunner(runtime="disabled", reason="windows development tier (test)")


class Empty(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: str = "ok"


def _loop_until_abort(ctx: JobContext, _: Empty) -> dict[str, Any]:
    while not ctx.should_abort():
        time.sleep(0.05)
    return {"stopped": True}


def _raise(ctx: JobContext, payload: Empty) -> dict[str, Any]:
    if payload.mode == "policy":
        raise SentinelError(ErrorClass.POLICY_BLOCKED, "denied mid-run")
    if payload.mode == "crash":
        raise ValueError("internal detail that must not reach the API: /secret/path")
    raise SentinelError(ErrorClass.INVALID_INPUT, "bad input")


SLOW = register(JobType("test.slow", Empty, _loop_until_abort, "core", 2, 1, "internal:demo-task"))
RAISES = register(JobType("test.raises", Empty, _raise, "core", 3, 10, "internal:demo-task"))
GATED = register(JobType("test.gated", Empty, _raise, "ingest", 3, 10, "api:sourcify", "fetch"))
EXEC = register(JobType("test.exec", Empty, _raise, "exec", 1, 10, "internal:demo-task"))


@pytest.fixture(scope="module", autouse=True)
def _registry(factory: sessionmaker[Session]) -> None:
    with transaction(factory) as session:
        sync_registry(session, load_registry(REPO_ROOT / "config" / "compliance" / "registry.yaml"))


def submit(factory: sessionmaker[Session], queue_app: Any, job_type: str, payload: dict[str, Any],
           key: str | None = None) -> tuple[uuid.UUID, bool]:  # fmt: skip
    with transaction(factory) as session:
        result = JobService(session, queue_app=queue_app, sandbox=SANDBOX).submit(
            job_type=job_type, idempotency_key=key or f"t:{uuid.uuid4()}", payload=payload, requested_by=None,
            correlation_id="test-corr-1", usage_mode="commercial", actor_type="system",
        )  # fmt: skip
        return result.job.id, result.created


def job(factory: sessionmaker[Session], job_id: uuid.UUID) -> Job:
    with factory() as session:
        return session.get_one(Job, job_id)


def events(factory: sessionmaker[Session], job_id: uuid.UUID) -> list[str]:
    with factory() as session:
        rows = session.execute(select(JobEvent).where(JobEvent.job_id == job_id).order_by(JobEvent.id)).scalars()
        return [r.to_state for r in rows]


def transport_status(factory: sessionmaker[Session], pjid: int | None) -> str | None:
    with factory() as session:
        return session.execute(text("SELECT status::text FROM procrastinate_jobs WHERE id = :i"), {"i": pjid}).scalar()


def test_submit_enqueues_transactionally(factory: sessionmaker[Session], queue_app: Any) -> None:
    job_id, created = submit(factory, queue_app, "demo.echo", {"message": "hi"})
    j = job(factory, job_id)
    assert created and j.state == "QUEUED" and j.pool == "core"
    assert events(factory, job_id) == ["PENDING", "QUEUED"]
    with factory() as session:
        row = session.execute(
            text("SELECT task_name, queue_name, args FROM procrastinate_jobs WHERE id = :i"),
            {"i": j.procrastinate_job_id},
        ).one()
    assert row.task_name == "sentinel.run_job" and row.queue_name == "core" and row.args == {"job_id": str(job_id)}


def test_rolled_back_submission_leaves_nothing(factory: sessionmaker[Session], queue_app: Any) -> None:
    session = factory()
    try:
        result = JobService(session, queue_app=queue_app, sandbox=SANDBOX).submit(
            job_type="demo.echo", idempotency_key=f"t:{uuid.uuid4()}", payload={"message": "x"}, requested_by=None,
            correlation_id=None, usage_mode="commercial", actor_type="system",
        )  # fmt: skip
        job_id, pjid = result.job.id, result.job.procrastinate_job_id
    finally:
        session.rollback()
        session.close()
    with factory() as check:
        assert check.get(Job, job_id) is None
    assert transport_status(factory, pjid) is None


def test_idempotency(factory: sessionmaker[Session], queue_app: Any) -> None:
    key = f"idem:{uuid.uuid4()}"
    first, created1 = submit(factory, queue_app, "demo.echo", {"message": "same"}, key)
    second, created2 = submit(factory, queue_app, "demo.echo", {"message": "same"}, key)
    assert first == second and created1 and not created2
    with factory() as session:
        count = session.execute(text("SELECT count(*) FROM job WHERE idempotency_key = :k"), {"k": key}).scalar_one()
    assert count == 1
    with pytest.raises(SentinelError) as info:
        submit(factory, queue_app, "demo.echo", {"message": "different"}, key)
    assert info.value.error_class == ErrorClass.CONFLICT


@pytest.mark.parametrize(
    ("job_type", "payload"),
    [("no.such.type", {}), ("demo.echo", {"message": ""}), ("demo.echo", {"message": "x", "fail_times": 99}),
     ("demo.echo", {"message": "x", "shell": "rm -rf /"})],
)  # fmt: skip
def test_invalid_submissions(factory: sessionmaker[Session], queue_app: Any, job_type: str,
                             payload: dict[str, Any]) -> None:  # fmt: skip
    with pytest.raises(SentinelError) as info:
        submit(factory, queue_app, job_type, payload)
    assert info.value.error_class == ErrorClass.INVALID_INPUT


def test_policy_blocks_before_enqueue(factory: sessionmaker[Session], queue_app: Any) -> None:
    job_id, _ = submit(factory, queue_app, "test.gated", {})
    j = job(factory, job_id)
    assert j.state == "BLOCKED" and j.error_class == "POLICY_BLOCKED" and j.procrastinate_job_id is None
    assert "REVIEW_REQUIRED" in (j.blocked_reason or "")


def test_exec_jobs_are_blocked_while_isolation_is_disabled(factory: sessionmaker[Session], queue_app: Any) -> None:
    job_id, _ = submit(factory, queue_app, "test.exec", {})
    j = job(factory, job_id)
    assert j.state == "BLOCKED" and j.error_class == "SANDBOX_UNAVAILABLE" and j.procrastinate_job_id is None


def test_cancel_queued_and_finished(factory: sessionmaker[Session], queue_app: Any) -> None:
    job_id, _ = submit(factory, queue_app, "demo.echo", {"message": "cancel me"})
    user_id = uuid.uuid4()
    with transaction(factory) as session, pytest.raises(SentinelError) as missing:
        JobService(session, queue_app=queue_app, sandbox=SANDBOX).cancel(uuid.uuid4(), by=user_id)
    assert missing.value.error_class == ErrorClass.NOT_FOUND
    with transaction(factory) as session:
        JobService(session, queue_app=queue_app, sandbox=SANDBOX).cancel(job_id, by=user_id)
    j = job(factory, job_id)
    assert j.state == "CANCELLED" and transport_status(factory, j.procrastinate_job_id) == "cancelled"
    with transaction(factory) as session, pytest.raises(SentinelError) as info:
        JobService(session, queue_app=queue_app, sandbox=SANDBOX).cancel(job_id, by=user_id)
    assert info.value.error_class == ErrorClass.CONFLICT


def _runtime(settings: Settings, factory: sessionmaker[Session], queue_app: Any) -> WorkerRuntime:
    return WorkerRuntime(settings=settings, factory=factory, queue_app=queue_app)


def _execute_in_process(rt: WorkerRuntime, job_id: uuid.UUID) -> str:
    j = job(rt.factory, job_id)
    claim = claim_job(rt.factory, job_id, j.procrastinate_job_id or -1, "in-process")
    assert claim is not None
    ctx = JobContext(factory=rt.factory, job_id=claim.job_id, procrastinate_job_id=claim.procrastinate_job_id,
                     attempt_no=claim.attempt_no, correlation_id=None, usage_mode="commercial")  # fmt: skip
    outcome = asyncio.run(_run_handler(ctx, claim))
    return finish_job(rt, claim, outcome, "in-process", 1)


def test_outcome_mapping(settings: Settings, factory: sessionmaker[Session], queue_app: Any) -> None:
    rt = _runtime(settings, factory, queue_app)
    blocked, _ = submit(factory, queue_app, "test.raises", {"mode": "policy"})
    assert _execute_in_process(rt, blocked) == "BLOCKED"
    invalid, _ = submit(factory, queue_app, "test.raises", {"mode": "invalid"})
    assert _execute_in_process(rt, invalid) == "FAILED"  # INVALID_INPUT is not retried
    crash, _ = submit(factory, queue_app, "test.raises", {"mode": "crash"})
    assert _execute_in_process(rt, crash) == "FAILED"
    message = job(factory, crash).error_message or ""
    assert "/secret/path" not in message and "see worker log" in message


def test_time_limit(settings: Settings, factory: sessionmaker[Session], queue_app: Any) -> None:
    rt = _runtime(settings, factory, queue_app)
    job_id, _ = submit(factory, queue_app, "test.slow", {})
    started = time.monotonic()
    assert _execute_in_process(rt, job_id) == "TIMED_OUT"
    assert time.monotonic() - started < 5
    assert job(factory, job_id).error_class == "TIMED_OUT"


def test_stale_transport_job_is_ignored(settings: Settings, factory: sessionmaker[Session], queue_app: Any) -> None:
    job_id, _ = submit(factory, queue_app, "demo.echo", {"message": "stale"})
    assert claim_job(factory, job_id, -12345, "w") is None
    assert job(factory, job_id).state == "QUEUED"


def test_stalled_recovery_requeues_then_fails(settings: Settings, factory: sessionmaker[Session],
                                              queue_app: Any) -> None:  # fmt: skip
    job_id, _ = submit(factory, queue_app, "test.slow", {})  # max_attempts = 2
    for expected in ("QUEUED", "FAILED"):
        j = job(factory, job_id)
        claim = claim_job(factory, job_id, j.procrastinate_job_id or -1, "doomed-worker")
        assert claim is not None
        with transaction(factory) as session:  # simulate a worker that died long ago
            session.execute(
                update(Job).where(Job.id == job_id).values(heartbeat_at=datetime.now(UTC) - timedelta(hours=1))
            )
        with transaction(factory) as session:
            report = recover(session, settings=settings, queue_app=queue_app)
        assert str(job_id) in (report.requeued if expected == "QUEUED" else report.failed)
        assert job(factory, job_id).state == expected
        assert transport_status(factory, claim.procrastinate_job_id) == "failed"
    assert events(factory, job_id) == ["PENDING", "QUEUED", "RUNNING", "STALLED", "QUEUED", "RUNNING", "STALLED",
                                       "FAILED"]  # fmt: skip


def test_recovery_cancels_stalled_cancellations(settings: Settings, factory: sessionmaker[Session],
                                                queue_app: Any) -> None:  # fmt: skip
    job_id, _ = submit(factory, queue_app, "demo.echo", {"message": "c"})
    j = job(factory, job_id)
    assert claim_job(factory, job_id, j.procrastinate_job_id or -1, "w") is not None
    with transaction(factory) as session:
        JobService(session, queue_app=queue_app, sandbox=SANDBOX).cancel(job_id, by=uuid.uuid4())
        session.execute(update(Job).where(Job.id == job_id).values(heartbeat_at=datetime.now(UTC) - timedelta(hours=1)))
    with transaction(factory) as session:
        recover(session, settings=settings, queue_app=queue_app)
    assert job(factory, job_id).state == "CANCELLED"
