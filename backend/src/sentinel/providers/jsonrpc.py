"""Read-only JSON-RPC client.

- READ-ONLY by construction: a fixed method allowlist is enforced before any network I/O; signing/sending,
  account, admin, debug and trace methods are rejected. ``eth_call`` is accepted only as ``[{to, data}, block]``
  with a function selector declared view-only in the seed database (no ``from``/``value``/``gas``, no state
  overrides).
- The endpoint URL is a ``SecretStr`` (it may embed an API key): it is never logged or put into an error message.
- Environment proxies are ignored and redirects are refused, so a request goes only to the configured endpoint.
- Responses are size-limited and parsed as JSON only.
- Every call is accounted (shared daily quota, circuit breaker, ``raw_response`` metadata row without the body).
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any, Protocol

from pydantic import SecretStr
from sqlalchemy.orm import Session, sessionmaker

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.repositories import ProviderRepository
from sentinel.db.session import transaction

READ_ONLY_METHODS = frozenset(
    {
        "eth_chainId",
        "eth_blockNumber",
        "eth_getBlockByNumber",
        "eth_getCode",
        "eth_getStorageAt",
        "eth_getLogs",
        "eth_getTransactionReceipt",
        "eth_getTransactionByHash",
        "eth_call",
    }
)
CIRCUIT_THRESHOLD = 5
CIRCUIT_OPEN_FOR = timedelta(seconds=60)
_ERROR_BODY_LIMIT = 200


@dataclass(frozen=True)
class HttpReply:
    status: int
    headers: dict[str, str]
    body: bytes


class Transport(Protocol):
    def post(self, url: str, body: bytes, *, timeout: float, max_bytes: int, user_agent: str) -> HttpReply: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # a redirect becomes an HTTPError (3xx) instead of a request to another host


class UrllibTransport:
    """Standard-library HTTP transport: no proxies from the environment, no redirects, streaming size cap."""

    def __init__(self) -> None:
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def post(self, url: str, body: bytes, *, timeout: float, max_bytes: int, user_agent: str) -> HttpReply:
        if not url.startswith(("http://", "https://")):
            raise SentinelError(ErrorClass.NOT_CONFIGURED, "RPC endpoint must be an http(s) URL")
        request = urllib.request.Request(  # noqa: S310 - scheme checked above
            url,
            data=body,
            method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": user_agent},
        )
        try:
            with self._opener.open(request, timeout=timeout) as response:
                data = response.read(max_bytes + 1)
                return HttpReply(response.status, {k.lower(): v for k, v in response.headers.items()}, data)
        except urllib.error.HTTPError as exc:
            data = exc.read(min(max_bytes, 64 * 1024) + 1) if exc.fp else b""
            return HttpReply(exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, data)
        except TimeoutError:
            raise SentinelError(ErrorClass.TRANSIENT, "RPC request timed out") from None
        except (urllib.error.URLError, ConnectionError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise SentinelError(ErrorClass.TRANSIENT, f"RPC connection failed ({type(reason).__name__})") from None

    def get(self, url: str, *, timeout: float, max_bytes: int, user_agent: str) -> HttpReply:
        """Plain HTTPS GET (REST metadata providers): same guarantees as ``post``; no credentials are added."""
        if not url.startswith("https://"):
            raise SentinelError(ErrorClass.NOT_CONFIGURED, "REST endpoint must be an https URL")
        request = urllib.request.Request(  # noqa: S310 - scheme checked above
            url, method="GET", headers={"Accept": "application/json", "User-Agent": user_agent}
        )
        try:
            with self._opener.open(request, timeout=timeout) as response:
                data = response.read(max_bytes + 1)
                return HttpReply(response.status, {k.lower(): v for k, v in response.headers.items()}, data)
        except urllib.error.HTTPError as exc:
            data = exc.read(min(max_bytes, 64 * 1024) + 1) if exc.fp else b""
            return HttpReply(exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, data)
        except TimeoutError:
            raise SentinelError(ErrorClass.TRANSIENT, "HTTP request timed out") from None
        except (urllib.error.URLError, ConnectionError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise SentinelError(ErrorClass.TRANSIENT, f"HTTP connection failed ({type(reason).__name__})") from None


class Accounting(Protocol):
    def before_call(self, provider_id: str) -> None: ...
    def record(
        self,
        provider_id: str,
        *,
        method: str,
        params: list[Any],
        status: int | None,
        body: bytes,
        error_class: ErrorClass | None,
    ) -> uuid.UUID | None: ...


class DbAccounting:
    """Accounting in short, separate transactions so counters survive a failed caller transaction."""

    def __init__(
        self,
        factory: sessionmaker[Session],
        *,
        component_id: str,
        usage_mode: str,
        daily_quota: int | None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._factory = factory
        self._component_id = component_id
        self._usage_mode = usage_mode
        self._daily_quota = daily_quota
        self._clock = clock

    def before_call(self, provider_id: str) -> None:
        now = self._clock()
        window = now.replace(hour=0, minute=0, second=0, microsecond=0)
        with transaction(self._factory) as session:
            repo = ProviderRepository(session)
            row = repo.get(provider_id)
            if row is not None and row.circuit_open_until is not None and row.circuit_open_until > now:
                wait = (row.circuit_open_until - now).total_seconds()
                raise SentinelError(ErrorClass.TRANSIENT, "provider circuit breaker is open", retry_after_s=wait)
            used = repo.increment_usage(provider_id, window)
            if self._daily_quota is not None and used > self._daily_quota:
                retry = (window + timedelta(days=1) - now).total_seconds()
                raise SentinelError(ErrorClass.RATE_LIMITED, "provider daily quota exhausted", retry_after_s=retry)

    def record(
        self,
        provider_id: str,
        *,
        method: str,
        params: list[Any],
        status: int | None,
        body: bytes,
        error_class: ErrorClass | None,
    ) -> uuid.UUID | None:
        now = self._clock()
        fingerprint = hashlib.sha256(json.dumps([method, params], sort_keys=True).encode()).digest()
        with transaction(self._factory) as session:
            repo = ProviderRepository(session)
            raw_id = repo.add_raw_response(
                {
                    "provider_id": provider_id,
                    "component_id": self._component_id,
                    "usage_mode": self._usage_mode,
                    "request_fingerprint": fingerprint,
                    "status_code": status,
                    "content_type": "application/json",
                    "size_bytes": len(body),
                    "sha256": hashlib.sha256(body).digest(),
                    "artifact_id": None,  # retention class no_store: metadata only
                    "fetched_at": now,
                    "error_class": error_class.value if error_class else None,
                }
            )
            if error_class in (ErrorClass.TRANSIENT, ErrorClass.RATE_LIMITED, ErrorClass.AUTH_FAILED):
                repo.record_failure(
                    provider_id, now, error_class.value, threshold=CIRCUIT_THRESHOLD, open_for=CIRCUIT_OPEN_FOR
                )
            elif error_class is None:
                repo.record_success(provider_id, now, "ok")
        return raw_id


def _retry_after(headers: dict[str, str]) -> float | None:
    value = headers.get("retry-after")
    if not value:
        return None
    try:
        return max(float(value), 0.0)
    except ValueError:
        try:
            return max((parsedate_to_datetime(value) - datetime.now(UTC)).total_seconds(), 0.0)
        except (TypeError, ValueError):
            return None


class JsonRpcClient:
    def __init__(
        self,
        *,
        provider_id: str,
        url: SecretStr,
        accounting: Accounting,
        timeout_s: float,
        max_response_bytes: int,
        rate_limit_per_sec: float,
        user_agent: str,
        allowed_call_selectors: frozenset[bytes] = frozenset(),
        max_calls: int | None = None,
        transport: Transport | None = None,
    ) -> None:
        self.provider_id = provider_id
        self._url = url
        self._accounting = accounting
        self._timeout = timeout_s
        self._max_bytes = max_response_bytes
        self._interval = 1.0 / rate_limit_per_sec
        self._user_agent = user_agent
        self._selectors = allowed_call_selectors
        self._max_calls = max_calls
        self._transport = transport or UrllibTransport()
        self._lock = threading.Lock()
        self._next_slot = 0.0
        self._ids = 0
        self.calls_made = 0
        self.last_raw_response_id: uuid.UUID | None = None

    def check_method(self, method: str, params: list[Any]) -> None:
        if method not in READ_ONLY_METHODS:
            raise SentinelError(
                ErrorClass.POLICY_BLOCKED, f"JSON-RPC method {method!r} is not on the read-only allowlist"
            )
        if method == "eth_call":
            if len(params) != 2 or not isinstance(params[0], dict) or set(params[0]) != {"to", "data"}:
                raise SentinelError(
                    ErrorClass.POLICY_BLOCKED, "eth_call must be [{to, data}, block] without from/value/gas/overrides"
                )
            data = params[0]["data"]
            selector = bytes.fromhex(data[2:10]) if isinstance(data, str) and len(data) >= 10 else b""
            if selector not in self._selectors:
                raise SentinelError(ErrorClass.POLICY_BLOCKED, "eth_call selector is not declared view-only in seeds")

    def call(self, method: str, params: list[Any]) -> Any:
        self.check_method(method, params)  # before budgets, accounting or any network I/O
        if self._max_calls is not None and self.calls_made >= self._max_calls:
            raise SentinelError(ErrorClass.BUDGET_EXHAUSTED, f"per-run provider call budget ({self._max_calls}) used")
        self._accounting.before_call(self.provider_id)
        self._throttle()
        self.calls_made += 1
        self._ids += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._ids, "method": method, "params": params}).encode()
        try:
            reply = self._transport.post(
                self._url.get_secret_value(),
                body,
                timeout=self._timeout,
                max_bytes=self._max_bytes,
                user_agent=self._user_agent,
            )
        except SentinelError as exc:
            self.last_raw_response_id = self._accounting.record(
                self.provider_id, method=method, params=params, status=None, body=b"", error_class=exc.error_class
            )
            raise
        error: SentinelError | None = None
        result: Any = None
        if reply.status == 429:
            error = SentinelError(ErrorClass.RATE_LIMITED, "RPC provider rate limit (HTTP 429)")
            error.retry_after_s = _retry_after(reply.headers)
        elif reply.status == 403 and "archive" in self._why(reply.body).lower():
            # Load-balanced public endpoints answer this for some nodes only (PublicNode, measured 2026-12-15: 6 of 48
            # identical-class log requests, independent of block age). Not an authentication problem: the job retries
            # with its normal bounded backoff. Genuinely old ranges are never requested (max_log_age_blocks).
            error = SentinelError(ErrorClass.TRANSIENT, f"RPC provider refused the range{self._why(reply.body)}")
        elif reply.status in (401, 403):
            error = SentinelError(
                ErrorClass.AUTH_FAILED,
                f"RPC provider rejected the request (HTTP {reply.status}){self._why(reply.body)}",
            )
        elif reply.status >= 500:
            error = SentinelError(ErrorClass.TRANSIENT, f"RPC provider error (HTTP {reply.status})")
        elif reply.status != 200:
            error = SentinelError(
                ErrorClass.INVALID_RESPONSE, f"unexpected HTTP status {reply.status}{self._why(reply.body)}"
            )
        elif len(reply.body) > self._max_bytes:
            error = SentinelError(ErrorClass.INVALID_RESPONSE, f"RPC response larger than {self._max_bytes} bytes")
        else:
            try:
                parsed = json.loads(reply.body)
            except (ValueError, UnicodeDecodeError):
                parsed = None
            if not isinstance(parsed, dict) or parsed.get("id") != self._ids:
                error = SentinelError(ErrorClass.INVALID_RESPONSE, "RPC response is not a matching JSON-RPC object")
            elif "error" in parsed:
                err = parsed["error"] if isinstance(parsed["error"], dict) else {}
                code = err.get("code")
                message = str(err.get("message", ""))[:_ERROR_BODY_LIMIT]
                cls = ErrorClass.RATE_LIMITED if code in (-32005, 429) else ErrorClass.INVALID_RESPONSE
                error = SentinelError(cls, f"RPC error {code}: {message}")
            elif "result" not in parsed:
                error = SentinelError(ErrorClass.INVALID_RESPONSE, "RPC response has no result")
            else:
                result = parsed["result"]
        self.last_raw_response_id = self._accounting.record(
            self.provider_id,
            method=method,
            params=params,
            status=reply.status,
            body=reply.body[: self._max_bytes + 1],
            error_class=error.error_class if error else None,
        )
        if error is not None:
            raise error
        return result

    def _why(self, body: bytes) -> str:
        """The provider's own JSON error message (bounded, printable, never the endpoint URL), for diagnosis."""
        try:
            parsed = json.loads(body[: 64 * 1024])
        except (ValueError, RecursionError):
            return ""
        error = parsed.get("error") if isinstance(parsed, dict) else None
        message = error.get("message") if isinstance(error, dict) else error
        if not isinstance(message, str):
            return ""
        text = "".join(c for c in message if c.isprintable()).replace(self._url.get_secret_value(), "[endpoint]")
        return f": {text[:_ERROR_BODY_LIMIT]}"

    def _throttle(self) -> None:
        with self._lock:
            now = time.monotonic()
            wait = self._next_slot - now
            self._next_slot = max(now, self._next_slot) + self._interval
        if wait > 0:
            time.sleep(wait)
