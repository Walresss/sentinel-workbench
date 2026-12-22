"""Context object passed to every task handler."""

from __future__ import annotations

import threading
import time
import uuid
from datetime import UTC, datetime

from sqlalchemy.orm import Session, sessionmaker

from sentinel.db.repositories import JobRepository
from sentinel.db.session import transaction
from sentinel.jobs.types import JobState


class JobAbortedError(Exception):
    """Raised by ``JobContext.check_abort`` when cancellation was requested or the time limit passed."""


def beat(factory: sessionmaker[Session], job_id: uuid.UUID, procrastinate_job_id: int) -> None:
    with transaction(factory) as session:
        JobRepository(session).touch_heartbeat(
            job_id,
            procrastinate_job_id,
            [JobState.RUNNING.value, JobState.CANCELLING.value],
            datetime.now(UTC),
        )


class JobContext:
    def __init__(
        self,
        *,
        factory: sessionmaker[Session],
        job_id: uuid.UUID,
        procrastinate_job_id: int,
        attempt_no: int,
        correlation_id: str | None,
        usage_mode: str,
    ) -> None:
        self._factory = factory
        self.job_id = job_id
        self.procrastinate_job_id = procrastinate_job_id
        self.attempt_no = attempt_no
        self.correlation_id = correlation_id
        self.usage_mode = usage_mode
        self.gaps: list[str] = []
        self._expired = threading.Event()
        self._last_check = 0.0
        self._last_answer = False

    @property
    def factory(self) -> sessionmaker[Session]:
        """Session factory for handlers that read/write domain data in their own short transactions."""
        return self._factory

    def mark_expired(self) -> None:
        self._expired.set()

    def should_abort(self) -> bool:
        if self._expired.is_set():
            return True
        now = time.monotonic()
        if now - self._last_check < 0.5:
            return self._last_answer
        self._last_check = now
        with transaction(self._factory) as session:
            state = JobRepository(session).state_of(self.job_id)
        self._last_answer = state in (JobState.CANCELLING.value, JobState.CANCELLED.value, None)
        return self._last_answer

    def check_abort(self) -> None:
        if self.should_abort():
            raise JobAbortedError

    def heartbeat(self) -> None:
        beat(self._factory, self.job_id, self.procrastinate_job_id)

    def record_gap(self, description: str) -> None:
        self.gaps.append(description[:500])
