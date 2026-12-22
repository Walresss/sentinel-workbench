"""Bounded HTTPS GET for metadata providers with a fixed address: throttle, quota, per-run budget, size limit, retries.

``label`` is what accounting and errors may see. The URL can carry an API key (Etherscan accepts it only as a query
parameter), so it never appears in an error, a log line or the database. Bodies are not stored.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from typing import Any, TypeVar

from sqlalchemy.orm import Session, sessionmaker

from sentinel.compliance.policy import PolicyEngine, UsageMode
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import ProviderConfig
from sentinel.providers.defillama import GetTransport
from sentinel.providers.jsonrpc import Accounting, DbAccounting, HttpReply, UrllibTransport, _retry_after

T = TypeVar("T")
_MAX_RETRY_WAIT_S = 60.0


class RestClient:
    def __init__(
        self,
        *,
        name: str,
        provider_id: str,
        accounting: Accounting,
        timeout_s: float,
        max_response_bytes: int,
        rate_limit_per_sec: float,
        user_agent: str,
        max_calls: int | None = None,
        max_retries: int = 2,
        transport: GetTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._name = name
        self.provider_id = provider_id
        self._accounting = accounting
        self._timeout = timeout_s
        self._max_bytes = max_response_bytes
        self._interval = 1.0 / rate_limit_per_sec
        self._user_agent = user_agent
        self._max_calls = max_calls
        self._max_retries = max_retries
        self._transport: GetTransport = transport or UrllibTransport()
        self._sleep = sleep
        self._lock = threading.Lock()
        self._next_slot = 0.0
        self.calls_made = 0

    def get(self, url: str, *, label: str, parse: Callable[[bytes], T]) -> T | None:
        """The parsed answer, or ``None`` for HTTP 404. ``parse`` may raise SentinelError for an error in the body."""
        attempt = 0
        while True:
            try:
                return self._attempt(url, label, parse)
            except SentinelError as exc:
                retryable = exc.error_class in (ErrorClass.TRANSIENT, ErrorClass.RATE_LIMITED)
                attempt += 1
                wait = exc.retry_after_s if exc.retry_after_s is not None else 2.0 * 2**attempt
                if not retryable or attempt > self._max_retries or wait > _MAX_RETRY_WAIT_S:
                    raise
                self._sleep(wait)

    def _attempt(self, url: str, label: str, parse: Callable[[bytes], T]) -> T | None:
        if self._max_calls is not None and self.calls_made >= self._max_calls:
            raise SentinelError(
                ErrorClass.BUDGET_EXHAUSTED, f"per-run {self._name} call budget ({self._max_calls}) used"
            )
        self._accounting.before_call(self.provider_id)
        with self._lock:
            now = time.monotonic()
            wait = self._next_slot - now
            self._next_slot = max(now, self._next_slot) + self._interval
        if wait > 0:
            self._sleep(wait)
        self.calls_made += 1
        reply: HttpReply | None = None
        result: T | None = None
        error: SentinelError | None = None
        try:
            reply = self._transport.get(
                url, timeout=self._timeout, max_bytes=self._max_bytes, user_agent=self._user_agent
            )
            if reply.status != 404:
                self._check(reply)
                result = parse(reply.body)
        except SentinelError as exc:
            error = exc
        self._accounting.record(
            self.provider_id,
            method=f"GET {label}",
            params=[],
            status=reply.status if reply else None,
            body=reply.body[: self._max_bytes + 1] if reply else b"",
            error_class=error.error_class if error else None,
        )
        if error is not None:
            raise error
        return result

    def _check(self, reply: HttpReply) -> None:
        if reply.status == 429:
            error = SentinelError(ErrorClass.RATE_LIMITED, f"{self._name} rate limit (HTTP 429)")
            error.retry_after_s = _retry_after(reply.headers)
            raise error
        if reply.status in (401, 403):
            raise SentinelError(ErrorClass.AUTH_FAILED, f"{self._name} refused the request (HTTP {reply.status})")
        if reply.status >= 500:
            raise SentinelError(ErrorClass.TRANSIENT, f"{self._name} server error (HTTP {reply.status})")
        if reply.status != 200:
            raise SentinelError(ErrorClass.INVALID_RESPONSE, f"{self._name}: unexpected HTTP status {reply.status}")
        if len(reply.body) > self._max_bytes:
            raise SentinelError(
                ErrorClass.INVALID_RESPONSE, f"{self._name} response larger than {self._max_bytes} bytes"
            )


def json_object(body: bytes, name: str) -> dict[str, Any]:
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise SentinelError(ErrorClass.INVALID_RESPONSE, f"{name} response is not JSON") from None
    if not isinstance(data, dict):
        raise SentinelError(ErrorClass.INVALID_RESPONSE, f"{name} response is not a JSON object")
    return data


def open_rest(
    session: Session,
    factory: sessionmaker[Session],
    row: ProviderConfig,
    *,
    name: str,
    settings: Settings,
    usage_mode: UsageMode,
    max_calls: int | None = None,
    transport: GetTransport | None = None,
) -> RestClient:
    """The licence policy decides first; a denial is audited."""
    if not row.enabled:
        raise SentinelError(ErrorClass.NOT_CONFIGURED, f"provider {row.id} is disabled by the operator")
    PolicyEngine(session).require(row.component_id, usage_mode, "fetch")
    return RestClient(
        name=name,
        provider_id=row.id,
        accounting=DbAccounting(
            factory, component_id=row.component_id, usage_mode=usage_mode, daily_quota=row.daily_quota
        ),
        timeout_s=row.timeout_ms / 1000,
        max_response_bytes=row.max_response_bytes,
        rate_limit_per_sec=float(row.rate_limit_per_sec),
        user_agent=settings.rpc_user_agent,
        max_calls=max_calls,
        transport=transport,
    )
