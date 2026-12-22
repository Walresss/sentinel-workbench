"""DefiLlama free public API adapter (ADR-036).

Terms basis (https://defillama.com/terms, effective 2025-06-24, read 2026-12-15): clause 7 grants a revocable,
non-transferable licence for *personal, non-commercial* use; clause 8 forbids copying/modifying or mirroring the
materials, republishing the data in any form, reselling it, using it for competitive purposes, and programmatic
access to any API other than the official public API. Sentinel therefore:

- calls only the official free host ``https://api.llama.fi`` and only ``/v2/chains``, ``/protocols`` and
  ``/protocol/{slug}``; the paid host (pro-api) and API keys are never used (a 402 "needs the API plan" is a policy
  stop, not something to work around); no website pages are fetched;
- processes responses transiently: raw bodies are never stored (``raw_response`` keeps size/hash/status metadata
  only), TVL figures are used in memory for selection and ranking and are never persisted;
- persists only what a research candidate needs (protocol slug, name, category and the EIP-155 chains it is listed
  on; for the search for small projects also its website, GitHub account, number of audits, day of listing and token
  address, ADR-047), attributed to DefiLlama and classified ``third_party_metadata`` (never on-chain evidence);
- exposes nothing beyond the loopback-only, authenticated Sentinel API (config refuses a non-loopback API host in
  personal mode) and never exports or forwards the data (purposes ``export``/``ai_processing`` denied).

Rate limits for the free API are not published ("Standard"): the default is one request every 5 s, a daily quota, a
per-run call budget, bounded retries honouring ``Retry-After`` and the shared circuit breaker.
"""

from __future__ import annotations

import json
import math
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from sqlalchemy.orm import Session, sessionmaker

from sentinel.compliance.policy import PolicyEngine, UsageMode
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import ProviderConfig
from sentinel.providers.jsonrpc import Accounting, DbAccounting, HttpReply, UrllibTransport, _retry_after

COMPONENT_ID = "api:defillama-public"
BASE_URL = "https://api.llama.fi"
TERMS_URL = "https://defillama.com/terms"
TERMS_VERSION = "2025-06-24"
ATTRIBUTION = (
    "Source: DefiLlama (defillama.com) free public API, used for personal non-commercial research under its Terms "
    f"of Use ({TERMS_VERSION}). Unverified third-party metadata; not independently observed on-chain."
)
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]{0,99}$")
_FIXED_PATHS = frozenset({"/v2/chains", "/protocols"})
_MAX_RETRY_WAIT_S = 60.0


class GetTransport(Protocol):
    def get(self, url: str, *, timeout: float, max_bytes: int, user_agent: str) -> HttpReply: ...


@dataclass(frozen=True)
class LlamaChain:
    name: str
    chain_id: int | None  # EIP-155 id when DefiLlama states one
    tvl_usd: float | None  # transient


@dataclass(frozen=True)
class LlamaProtocol:
    slug: str
    name: str
    category: str | None
    chains: tuple[str, ...]  # DefiLlama chain names
    tvl_usd: float | None  # transient
    listed_at: int | None = None  # Unix time
    audits: int = 0  # as DefiLlama counts them: 0 also stands for "nobody told us"
    website_url: str | None = None
    github: tuple[str, ...] = ()  # accounts, not repositories
    token: str | None = None  # "0x..." on Ethereum, "<chain>:0x..." elsewhere
    gecko_id: str | None = None
    module: str | None = None
    code_path: str | None = None
    deprecated: bool = False


@dataclass(frozen=True)
class LlamaProtocolDetail:
    """Transient metadata of one protocol (never persisted)."""

    slug: str
    name: str
    category: str | None
    chains: tuple[str, ...]
    website_url: str | None
    current_chain_tvls: dict[str, float] = field(default_factory=dict)


def _text(value: Any, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = " ".join(value.split())
    return cleaned[:limit] if cleaned else None


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    number = float(value)
    return number if math.isfinite(number) and number >= 0 else None


def _digits(value: Any) -> Any:
    return int(value) if isinstance(value, str) and re.fullmatch(r"[0-9]{1,4}", value) else value


def _website(value: Any) -> str | None:
    return value if isinstance(value, str) and re.fullmatch(r"https?://[^\s\"'<>]{1,300}", value) else None


def _github(value: Any) -> tuple[str, ...]:
    names = value if isinstance(value, list) else [value]
    return tuple(n for n in names if isinstance(n, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9\-]{0,38}", n))[:5]


def check_slug(slug: str) -> str:
    if not _SLUG_RE.fullmatch(slug):
        raise SentinelError(ErrorClass.INVALID_INPUT, "DefiLlama protocol slug must match [a-z0-9][a-z0-9.-]*")
    return slug


class DefiLlamaClient:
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
            raise SentinelError(
                ErrorClass.POLICY_BLOCKED, f"DefiLlama adapter only uses the official free API host {BASE_URL}"
            )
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

    # --- transport ----------------------------------------------------------------------------------------------
    @staticmethod
    def check_path(path: str) -> None:
        if path in _FIXED_PATHS:
            return
        if path.startswith("/protocol/") and _SLUG_RE.fullmatch(path.removeprefix("/protocol/")):
            return
        raise SentinelError(ErrorClass.POLICY_BLOCKED, f"DefiLlama path {path!r} is not on the adapter allowlist")

    def _get(self, path: str) -> Any:
        self.check_path(path)  # before budgets, accounting or any network I/O
        attempt = 0
        while True:
            try:
                return self._attempt(path)
            except SentinelError as exc:
                retryable = exc.error_class in (ErrorClass.TRANSIENT, ErrorClass.RATE_LIMITED)
                if not retryable or attempt >= self._max_retries:
                    raise
                attempt += 1
                wait = exc.retry_after_s if exc.retry_after_s is not None else 2.0 * 2**attempt
                if wait > _MAX_RETRY_WAIT_S:
                    raise
                self._sleep(wait)

    def _attempt(self, path: str) -> Any:
        if self._max_calls is not None and self.calls_made >= self._max_calls:
            raise SentinelError(ErrorClass.BUDGET_EXHAUSTED, f"per-run DefiLlama call budget ({self._max_calls}) used")
        self._accounting.before_call(self.provider_id)
        self._throttle()
        self.calls_made += 1
        method = f"GET {path}"
        try:
            reply = self._transport.get(
                BASE_URL + path, timeout=self._timeout, max_bytes=self._max_bytes, user_agent=self._user_agent
            )
        except SentinelError as exc:
            self._accounting.record(
                self.provider_id, method=method, params=[], status=None, body=b"", error_class=exc.error_class
            )
            raise
        error: SentinelError | None = None
        parsed: Any = None
        if reply.status == 429:
            error = SentinelError(ErrorClass.RATE_LIMITED, "DefiLlama free API rate limit (HTTP 429)")
            error.retry_after_s = _retry_after(reply.headers)
        elif reply.status == 402:
            error = SentinelError(
                ErrorClass.POLICY_BLOCKED, "DefiLlama endpoint needs the paid API plan (HTTP 402); not used"
            )
        elif reply.status in (401, 403):
            error = SentinelError(ErrorClass.AUTH_FAILED, f"DefiLlama rejected the request (HTTP {reply.status})")
        elif reply.status == 404:
            error = SentinelError(ErrorClass.NOT_FOUND, "DefiLlama has no such resource (HTTP 404)")
        elif reply.status >= 500:
            error = SentinelError(ErrorClass.TRANSIENT, f"DefiLlama server error (HTTP {reply.status})")
        elif reply.status != 200:
            error = SentinelError(ErrorClass.INVALID_RESPONSE, f"unexpected HTTP status {reply.status}")
        elif len(reply.body) > self._max_bytes:
            error = SentinelError(
                ErrorClass.INVALID_RESPONSE, f"DefiLlama response larger than {self._max_bytes} bytes"
            )
        else:
            try:
                parsed = json.loads(reply.body)
            except (ValueError, UnicodeDecodeError):
                error = SentinelError(ErrorClass.INVALID_RESPONSE, "DefiLlama response is not JSON")
        # metadata only (size, sha256, status): the body is not stored (retention class no_store)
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

    def _throttle(self) -> None:
        with self._lock:
            now = time.monotonic()
            wait = self._next_slot - now
            self._next_slot = max(now, self._next_slot) + self._interval
        if wait > 0:
            self._sleep(wait)

    # --- endpoints ----------------------------------------------------------------------------------------------
    def chains(self) -> list[LlamaChain]:
        data = self._get("/v2/chains")
        if not isinstance(data, list):
            raise SentinelError(ErrorClass.INVALID_RESPONSE, "DefiLlama /v2/chains is not a JSON array")
        out: list[LlamaChain] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            name = _text(item.get("name"), 100)
            if name is None:
                continue
            raw_id = item.get("chainId")
            chain_id = raw_id if isinstance(raw_id, int) and not isinstance(raw_id, bool) and raw_id > 0 else None
            if isinstance(raw_id, str) and raw_id.isdigit() and int(raw_id) > 0:
                chain_id = int(raw_id)
            out.append(LlamaChain(name=name, chain_id=chain_id, tvl_usd=_number(item.get("tvl"))))
        return out

    def protocols(self) -> list[LlamaProtocol]:
        data = self._get("/protocols")
        if not isinstance(data, list):
            raise SentinelError(ErrorClass.INVALID_RESPONSE, "DefiLlama /protocols is not a JSON array")
        out: list[LlamaProtocol] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            slug = item.get("slug")
            name = _text(item.get("name"), 200)
            if not isinstance(slug, str) or not _SLUG_RE.fullmatch(slug) or name is None:
                continue
            chains = tuple(c for c in (_text(x, 100) for x in item.get("chains") or []) if c)
            audits, listed_at = _number(_digits(item.get("audits"))), _number(item.get("listedAt"))
            out.append(
                LlamaProtocol(
                    slug=slug,
                    name=name,
                    category=_text(item.get("category"), 60),
                    chains=chains[:100],
                    tvl_usd=_number(item.get("tvl")),
                    listed_at=int(listed_at) if listed_at else None,
                    audits=int(audits or 0),
                    website_url=_website(item.get("url")),
                    github=_github(item.get("github")),
                    token=_text(item.get("address"), 100),
                    gecko_id=_text(item.get("gecko_id"), 100),
                    module=_text(item.get("module"), 200),
                    code_path=_text(item.get("tvlCodePath"), 300),
                    deprecated=item.get("deprecated") is True or bool(item.get("deadUrl")),
                )
            )
        return out

    def protocol(self, slug: str) -> LlamaProtocolDetail:
        data = self._get(f"/protocol/{check_slug(slug)}")
        if not isinstance(data, dict):
            raise SentinelError(ErrorClass.INVALID_RESPONSE, "DefiLlama /protocol response is not a JSON object")
        name = _text(data.get("name"), 200)
        if name is None:
            raise SentinelError(ErrorClass.INVALID_RESPONSE, "DefiLlama /protocol response has no name")
        current = data.get("currentChainTvls")
        tvls = (
            {
                k[:100]: v
                for k, v in ((k, _number(v)) for k, v in current.items() if isinstance(k, str))
                if v is not None
            }
            if isinstance(current, dict)
            else {}
        )
        chains = tuple(c for c in (_text(x, 100) for x in data.get("chains") or []) if c)
        return LlamaProtocolDetail(
            slug=slug,
            name=name,
            category=_text(data.get("category"), 60),
            chains=chains[:100],
            website_url=_website(data.get("url")),
            current_chain_tvls=tvls,
        )


def open_defillama(
    session: Session,
    factory: sessionmaker[Session],
    row: ProviderConfig,
    *,
    settings: Settings,
    usage_mode: UsageMode,
    max_calls: int | None = None,
    transport: GetTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> DefiLlamaClient:
    if row.adapter != "defillama":
        raise SentinelError(ErrorClass.INVALID_INPUT, f"provider {row.id} is not a DefiLlama provider")
    if not row.enabled:
        raise SentinelError(ErrorClass.NOT_CONFIGURED, f"provider {row.id} is disabled by the operator")
    PolicyEngine(session).require(row.component_id, usage_mode, "fetch")  # audited denial outside personal mode
    options = row.options or {}
    return DefiLlamaClient(
        provider_id=row.id,
        base_url=row.base_url or "",
        accounting=DbAccounting(
            factory, component_id=row.component_id, usage_mode=usage_mode, daily_quota=row.daily_quota
        ),
        timeout_s=row.timeout_ms / 1000,
        max_response_bytes=row.max_response_bytes,
        rate_limit_per_sec=float(row.rate_limit_per_sec),
        user_agent=settings.rpc_user_agent,
        max_calls=max_calls if max_calls is not None else int(options.get("max_calls_per_run", 10)),
        max_retries=int(options.get("max_retries", 2)),
        transport=transport,
        sleep=sleep,
    )
