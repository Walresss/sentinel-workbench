"""Sourcify v2 verified-source adapter.

Permission status (2026-12-15): Sourcify publishes no terms of service or data licence that we could find
(docs.sourcify.dev; KL-023), so ``api:sourcify`` stays REVIEW_REQUIRED and the provider ships *disabled*. The adapter
is complete and tested against recorded-shape fixtures; enabling it is an operator decision (an
``operator_acknowledgement`` review for personal research, or a legal review).

- Host ``https://sourcify.dev/server`` only; one endpoint: ``GET /v2/contract/{chainId}/{address}`` with a fixed
  field list (no bytecode blobs); allowlisted before I/O; no key; throttle, quota, budget, ≤ 2 retries honouring
  ``Retry-After``; raw bodies are not stored (``raw_response`` metadata only).
- Response content is untrusted data: sizes are bounded and only documented fields are read.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import to_checksum
from sentinel.providers.defillama import GetTransport
from sentinel.providers.jsonrpc import Accounting, UrllibTransport, _retry_after

BASE_URL = "https://sourcify.dev/server"
FIELDS = "abi,compilation,sources,stdJsonInput,proxyResolution,deployment"
_PATH_RE = re.compile(r"^/v2/contract/[1-9][0-9]{0,19}/0x[0-9a-fA-F]{40}$")
_MAX_RETRY_WAIT_S = 60.0


@dataclass(frozen=True)
class VerifiedContract:
    match: str | None  # "exact_match" | "match" | None
    language: str | None
    compiler_version: str | None
    compiler_settings: dict[str, Any]
    contract_name: str | None
    fully_qualified_name: str | None
    sources: dict[str, str]
    abi: list[Any] | None
    proxy: dict[str, Any] | None  # Sourcify's own proxy resolution (third-party claim)
    deployment: dict[str, Any] = field(default_factory=dict)


class SourcifyClient:
    def __init__(
        self,
        *,
        provider_id: str,
        base_url: str,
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
        if base_url.rstrip("/") != BASE_URL:
            raise SentinelError(ErrorClass.POLICY_BLOCKED, f"Sourcify adapter only uses {BASE_URL}")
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

    def lookup(self, chain_id: int, address: bytes) -> VerifiedContract | None:
        """Verified contract data, or ``None`` when Sourcify has no verification for the address (HTTP 404)."""
        path = f"/v2/contract/{chain_id}/{to_checksum(address)}"
        if not _PATH_RE.fullmatch(path):
            raise SentinelError(ErrorClass.POLICY_BLOCKED, "Sourcify path is not on the adapter allowlist")
        attempt = 0
        while True:
            try:
                data = self._attempt(path)
                break
            except SentinelError as exc:
                retryable = exc.error_class in (ErrorClass.TRANSIENT, ErrorClass.RATE_LIMITED)
                if not retryable or attempt >= self._max_retries:
                    raise
                attempt += 1
                wait = exc.retry_after_s if exc.retry_after_s is not None else 2.0 * 2**attempt
                if wait > _MAX_RETRY_WAIT_S:
                    raise
                self._sleep(wait)
        return None if data is None else _parse(data)

    def _attempt(self, path: str) -> Any:
        if self._max_calls is not None and self.calls_made >= self._max_calls:
            raise SentinelError(ErrorClass.BUDGET_EXHAUSTED, f"per-run Sourcify call budget ({self._max_calls}) used")
        self._accounting.before_call(self.provider_id)
        with self._lock:
            now = time.monotonic()
            wait = self._next_slot - now
            self._next_slot = max(now, self._next_slot) + self._interval
        if wait > 0:
            self._sleep(wait)
        self.calls_made += 1
        method = f"GET {path}"
        url = f"{BASE_URL}{path}?fields={FIELDS}"
        try:
            reply = self._transport.get(
                url, timeout=self._timeout, max_bytes=self._max_bytes, user_agent=self._user_agent
            )
        except SentinelError as exc:
            self._accounting.record(
                self.provider_id, method=method, params=[], status=None, body=b"", error_class=exc.error_class
            )
            raise
        error: SentinelError | None = None
        parsed: Any = None
        if reply.status == 404:
            parsed = None  # not verified on Sourcify (documented meaning of 404)
        elif reply.status == 429:
            error = SentinelError(ErrorClass.RATE_LIMITED, "Sourcify rate limit (HTTP 429)")
            error.retry_after_s = _retry_after(reply.headers)
        elif reply.status == 400:
            error = SentinelError(ErrorClass.INVALID_INPUT, "Sourcify rejected the chain/address (HTTP 400)")
        elif reply.status in (401, 403):
            error = SentinelError(ErrorClass.AUTH_FAILED, f"Sourcify refused the request (HTTP {reply.status})")
        elif reply.status >= 500:
            error = SentinelError(ErrorClass.TRANSIENT, f"Sourcify server error (HTTP {reply.status})")
        elif reply.status != 200:
            error = SentinelError(ErrorClass.INVALID_RESPONSE, f"unexpected HTTP status {reply.status}")
        elif len(reply.body) > self._max_bytes:
            error = SentinelError(ErrorClass.INVALID_RESPONSE, f"Sourcify response larger than {self._max_bytes} bytes")
        else:
            try:
                parsed = json.loads(reply.body)
            except (ValueError, UnicodeDecodeError):
                error = SentinelError(ErrorClass.INVALID_RESPONSE, "Sourcify response is not JSON")
            if error is None and not isinstance(parsed, dict):
                error = SentinelError(ErrorClass.INVALID_RESPONSE, "Sourcify response is not a JSON object")
        self._accounting.record(
            self.provider_id,
            method=method,
            params=[],
            status=reply.status,
            body=reply.body[: self._max_bytes + 1],
            error_class=error.error_class if error else None,
        )
        if error is not None:
            raise error
        return parsed


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any, limit: int) -> str | None:
    return str(value)[:limit] if value else None


def _parse(data: dict[str, Any]) -> VerifiedContract:
    match = data.get("match") if data.get("match") in ("exact_match", "match") else None
    compilation = _obj(data.get("compilation"))
    std_input = _obj(data.get("stdJsonInput"))
    sources = {
        str(path): entry["content"]
        for path, entry in _obj(data.get("sources")).items()
        if isinstance(entry, dict) and isinstance(entry.get("content"), str)
    }
    if match and not sources:
        raise SentinelError(ErrorClass.INVALID_RESPONSE, "Sourcify reported a match but returned no sources")
    settings = _obj(compilation.get("compilerSettings")) or _obj(std_input.get("settings"))
    proxy = data.get("proxyResolution")
    abi = data.get("abi")
    return VerifiedContract(
        match=match,
        language=_text(compilation.get("language") or std_input.get("language"), 20),
        compiler_version=_text(compilation.get("compilerVersion"), 80),
        compiler_settings={k: v for k, v in settings.items() if k != "outputSelection"},
        contract_name=_text(compilation.get("name"), 128),
        fully_qualified_name=_text(compilation.get("fullyQualifiedName"), 400),
        sources=sources,
        abi=abi if isinstance(abi, list) else None,
        proxy=proxy if isinstance(proxy, dict) else None,
        deployment=_obj(data.get("deployment")),
    )
