"""Claude as the model behind the AI layer (ADR-046), through the official Anthropic SDK.

One call is one turn. The conversation is only ever extended: Claude's own blocks go back exactly as they came. Source
code leaves this machine here and nowhere else: the address is fixed, and the key is the one stored for Sentinel.
Claude has no tools of its own: it can ask for the tools of ``sentinel.ai.tools`` and nothing more.
"""

from __future__ import annotations

import json
import logging
from decimal import Decimal
from typing import Any, Literal, cast

import anthropic
import httpx2
from anthropic.types.beta import BetaMessage
from pydantic import SecretStr

from sentinel.ai.model import ModelResponse, StopReason, ToolCall
from sentinel.core.errors import ErrorClass, SentinelError

logger = logging.getLogger("sentinel.ai")
API_URL = "https://api.anthropic.com"
Effort = Literal["low", "medium", "high", "xhigh", "max"]
MAX_REPLY_TOKENS = 20_000  # includes thinking; one reply costs at most this much more than the limit of a run
_FALLBACK_BETA = "server-side-fallback-2026-07-01"
_TIMEOUT_SECONDS = 600.0

# US dollars per million tokens: input, output, cache write (5 minutes), cache read. platform.claude.com, 2026-12-22.
_PRICES: dict[str, tuple[str, str, str, str]] = {
    "claude-opus-5-6": ("4", "20", "5", "0.20"),
    "claude-opus-5-5": ("4", "20", "5", "0.20"),
    "claude-opus-5": ("5", "25", "6.25", "0.50"),
    "claude-opus-4-8": ("5", "25", "6.25", "0.50"),
    "claude-sonnet-5-6": ("2", "10", "2.50", "0.10"),
    "claude-sonnet-5-5": ("2", "10", "2.50", "0.10"),
    "claude-sonnet-5": ("2", "10", "2.50", "0.20"),
}
_UNKNOWN = ("10", "50", "12.50", "1")  # a model without an entry is counted too high rather than too low

_STOP: dict[str | None, StopReason] = {
    "end_turn": "end_turn",
    "stop_sequence": "end_turn",
    "tool_use": "tool_use",
    "max_tokens": "max_tokens",
    "model_context_window_exceeded": "max_tokens",
    "refusal": "refusal",
}


class ClaudeProvider:
    provider_id = "anthropic"
    component_id = "model:anthropic-api"

    def __init__(
        self, key: SecretStr, model: str, effort: Effort, *, transport: httpx2.BaseTransport | None = None
    ) -> None:
        self.model_id: str | None = model
        self._model, self._effort = model, effort
        client = httpx2.Client(transport=transport, timeout=_TIMEOUT_SECONDS, follow_redirects=False, trust_env=False)
        self._client = anthropic.Anthropic(
            api_key=key.get_secret_value(), base_url=API_URL, http_client=client, max_retries=1, open_telemetry=False
        )

    def configured(self) -> tuple[bool, str]:
        return True, f"Claude ({self._model}) through the Anthropic API"

    def run_turn(self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ModelResponse:
        try:
            reply = self._client.beta.messages.create(
                model=self._model,
                max_tokens=MAX_REPLY_TOKENS,
                system=system,
                messages=cast(Any, [_outgoing(m) for m in messages]),
                tools=cast(Any, tools),
                thinking={"type": "adaptive"},  # a fallback model would answer without thinking otherwise
                output_config={"effort": self._effort},
                cache_control={"type": "ephemeral"},
                # Security work can be declined by mistake. The API then asks the model it recommends for that case.
                fallbacks="default",
                betas=[_FALLBACK_BETA],
                timeout=_TIMEOUT_SECONDS,
            )
        except anthropic.APIError as exc:
            raise _failure(exc) from None
        return _incoming(reply, self._model)


def _outgoing(message: dict[str, Any]) -> dict[str, Any]:
    if message["role"] == "assistant":
        return {"role": "assistant", "content": message["blocks"]}
    if message["role"] == "tool":
        results = [
            {
                "type": "tool_result",
                "tool_use_id": r["id"],
                "content": json.dumps(r["result"], ensure_ascii=False, default=str),
                "is_error": "error" in r["result"],
            }
            for r in message["results"]
        ]
        return {"role": "user", "content": results}
    return {"role": message["role"], "content": message["content"]}


def _incoming(reply: BetaMessage, requested: str) -> ModelResponse:
    stop = _STOP.get(reply.stop_reason)
    if stop is None:
        raise SentinelError(ErrorClass.INVALID_RESPONSE, f"Claude stopped for an unknown reason ({reply.stop_reason})")
    details = reply.stop_details if stop == "refusal" else None
    usage = reply.usage
    return ModelResponse(
        stop_reason=stop,
        text="".join(b.text for b in reply.content if b.type == "text"),
        tool_calls=[
            ToolCall(b.id, b.name, b.input if isinstance(b.input, dict) else {})
            for b in reply.content
            if b.type == "tool_use"
        ],
        input_tokens=usage.input_tokens
        + (usage.cache_read_input_tokens or 0)
        + (usage.cache_creation_input_tokens or 0),
        output_tokens=usage.output_tokens,
        cost_usd=_cost(reply, requested),
        blocks=[b.to_dict(mode="json") for b in reply.content],
        note=f"declined by a safety check ({getattr(details, 'category', None) or 'no category'})" if details else "",
    )


def _cost(reply: BetaMessage, requested: str) -> Decimal:
    """What this reply costs at list prices. With a fallback every attempt is counted, also one that is not billed."""
    attempts: list[Any] = [i for i in (reply.usage.iterations or []) if getattr(i, "model", None)] or [reply.usage]
    total = Decimal(0)
    for used in attempts:
        model = getattr(used, "model", None) or reply.model or requested
        price = [Decimal(p) for p in _PRICES.get(model, _UNKNOWN)]
        counts = (
            used.input_tokens,
            used.output_tokens,
            used.cache_creation_input_tokens or 0,
            used.cache_read_input_tokens or 0,
        )
        total += sum((n * p for n, p in zip(counts, price, strict=True)), Decimal(0))
    return total / 1_000_000


def _failure(exc: anthropic.APIError) -> SentinelError:
    """The message of the API stays in the log. It can quote the request, and that contains source code."""
    status = getattr(exc, "status_code", None)
    logger.warning("the Anthropic API did not answer", extra={"status": status, "error": type(exc).__name__})
    if status == 401:
        return SentinelError(ErrorClass.AUTH_FAILED, "Anthropic does not accept the stored API key")
    if status == 402 or "credit balance" in str(exc).lower():
        return SentinelError(ErrorClass.PERMISSION_DENIED, "the Anthropic account has no credit left")
    if status == 403:
        return SentinelError(ErrorClass.PERMISSION_DENIED, "this API key may not use the chosen Claude model")
    if status == 404:
        return SentinelError(ErrorClass.NOT_FOUND, "Anthropic does not know the chosen Claude model")
    if status == 429:
        return SentinelError(ErrorClass.RATE_LIMITED, "the rate or spend limit of the Anthropic account is reached")
    if status is None or status >= 500:
        return SentinelError(ErrorClass.TRANSIENT, "the Anthropic API cannot be reached or is overloaded")
    return SentinelError(ErrorClass.PERMANENT, f"the Anthropic API refused the request (HTTP {status})")
