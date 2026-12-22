"""Job states, allowed transitions, job-type registry and backoff."""

from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel

if TYPE_CHECKING:
    from sentinel.jobs.context import JobContext


class JobState(StrEnum):
    PENDING = "PENDING"
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    RETRY_WAIT = "RETRY_WAIT"
    CANCELLING = "CANCELLING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    CANCELLED = "CANCELLED"
    BLOCKED = "BLOCKED"
    STALLED = "STALLED"


TERMINAL: frozenset[JobState] = frozenset(
    {JobState.SUCCEEDED, JobState.FAILED, JobState.TIMED_OUT, JobState.CANCELLED, JobState.BLOCKED}
)

TRANSITIONS: dict[JobState, frozenset[JobState]] = {
    JobState.PENDING: frozenset({JobState.QUEUED, JobState.BLOCKED, JobState.CANCELLED}),
    JobState.QUEUED: frozenset({JobState.RUNNING, JobState.CANCELLED}),
    JobState.RUNNING: frozenset(
        {
            JobState.SUCCEEDED,
            JobState.RETRY_WAIT,
            JobState.FAILED,
            JobState.TIMED_OUT,
            JobState.BLOCKED,
            JobState.CANCELLING,
            JobState.STALLED,
        }
    ),
    JobState.RETRY_WAIT: frozenset({JobState.QUEUED, JobState.CANCELLED}),
    JobState.CANCELLING: frozenset(
        {
            JobState.CANCELLED,
            JobState.SUCCEEDED,
            JobState.FAILED,
            JobState.TIMED_OUT,
            JobState.BLOCKED,
            JobState.STALLED,
        }
    ),
    JobState.STALLED: frozenset({JobState.QUEUED, JobState.FAILED, JobState.CANCELLED}),
}


def can_transition(src: JobState, dst: JobState) -> bool:
    return dst in TRANSITIONS.get(src, frozenset())


Queue = Literal["ingest", "core", "exec", "ai", "maintenance"]
Purpose = Literal["fetch", "store", "analyze", "display", "export", "ai_processing"]
Handler = Callable[["JobContext", Any], BaseModel | dict[str, Any]]


@dataclass(frozen=True)
class JobType:
    name: str
    input_model: type[BaseModel]
    handler: Handler
    queue: Queue
    max_attempts: int
    timeout_seconds: int
    component_id: str  # compliance registry id checked by the policy engine at submission
    purpose: Purpose = "analyze"


_REGISTRY: dict[str, JobType] = {}


def register(job_type: JobType) -> JobType:
    if job_type.name in _REGISTRY:
        raise ValueError(f"job type {job_type.name!r} registered twice")
    _REGISTRY[job_type.name] = job_type
    return job_type


def get_job_type(name: str) -> JobType | None:
    return _REGISTRY.get(name)


def job_types() -> dict[str, JobType]:
    return dict(_REGISTRY)


def backoff_seconds(attempt_no: int, *, base: float, cap: float, retry_after: float | None = None) -> float:
    """Exponential backoff with jitter: base * 2^(attempt-1), capped, +/-20 %; provider Retry-After wins."""
    if retry_after is not None and retry_after > 0:
        return min(retry_after, cap) if cap > 0 else retry_after
    raw = min(cap, base * (2 ** max(attempt_no - 1, 0)))
    jitter: float = random.uniform(0.8, 1.2)  # noqa: S311 - jitter, not security
    return float(raw * jitter)
