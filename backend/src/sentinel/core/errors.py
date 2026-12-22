"""Error taxonomy shared by services, jobs and the API."""

from __future__ import annotations

from enum import StrEnum


class ErrorClass(StrEnum):
    TRANSIENT = "TRANSIENT"
    RATE_LIMITED = "RATE_LIMITED"
    NOT_CONFIGURED = "NOT_CONFIGURED"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    SCOPE_BLOCKED = "SCOPE_BLOCKED"
    SANDBOX_UNAVAILABLE = "SANDBOX_UNAVAILABLE"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    AUTH_FAILED = "AUTH_FAILED"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    NOT_FOUND = "NOT_FOUND"
    CONFLICT = "CONFLICT"
    INVALID_INPUT = "INVALID_INPUT"
    INVALID_RESPONSE = "INVALID_RESPONSE"
    TOOL_UNAVAILABLE = "TOOL_UNAVAILABLE"
    TIMED_OUT = "TIMED_OUT"
    PERMANENT = "PERMANENT"


RETRYABLE: frozenset[ErrorClass] = frozenset({ErrorClass.TRANSIENT, ErrorClass.RATE_LIMITED})
BLOCKING: frozenset[ErrorClass] = frozenset(
    {
        ErrorClass.POLICY_BLOCKED,
        ErrorClass.SCOPE_BLOCKED,
        ErrorClass.SANDBOX_UNAVAILABLE,
        ErrorClass.BUDGET_EXHAUSTED,
    }
)


class SentinelError(Exception):
    """An expected, classified failure. ``safe_message`` never contains secrets or raw provider bodies."""

    def __init__(self, error_class: ErrorClass, safe_message: str, *, retry_after_s: float | None = None) -> None:
        super().__init__(safe_message)
        self.error_class = error_class
        self.safe_message = safe_message
        self.retry_after_s = retry_after_s

    def __repr__(self) -> str:
        return f"SentinelError({self.error_class.value}, {self.safe_message!r})"
