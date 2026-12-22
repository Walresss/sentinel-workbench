"""Model provider interface (ADR-030) and the choice of the provider (ADR-046).

Claude is used when the operator has accepted its terms and stored a key. In every other case the null provider says
what is missing. Everything else in Sentinel works without a model.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Literal, Protocol

from sqlalchemy.orm import Session

from sentinel.compliance.gate import resolve_gated_secret
from sentinel.compliance.policy import PolicyEngine
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.repositories import ProviderRepository
from sentinel.providers.status import ProviderStatusService
from sentinel.secrets import SecretProvider

StopReason = Literal["end_turn", "tool_use", "max_tokens", "refusal"]


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class ModelResponse:
    stop_reason: StopReason
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: Decimal = Decimal(0)
    blocks: list[dict[str, Any]] = field(default_factory=list)  # the reply as it came, for the next request
    note: str = ""  # why the model stopped, if it says so


class ModelProvider(Protocol):
    provider_id: str
    component_id: str  # compliance registry id: the destination checked by PolicyEngine.evaluate_flow
    model_id: str | None

    def configured(self) -> tuple[bool, str]: ...

    def run_turn(self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ModelResponse: ...


class NullModelProvider:
    provider_id = "none"
    component_id = "internal:ai-research-layer"
    model_id: str | None = None

    def __init__(self, reason: str = "no model provider is configured") -> None:
        self._reason = reason

    def configured(self) -> tuple[bool, str]:
        return False, self._reason

    def run_turn(self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ModelResponse:
        raise SentinelError(ErrorClass.NOT_CONFIGURED, "no model provider is configured")


def build_model_provider(session: Session, settings: Settings, secrets: SecretProvider) -> ModelProvider:
    """The key is read only after the policy allowed the provider."""
    from sentinel.ai.claude import ClaudeProvider

    row = ProviderRepository(session).get(ClaudeProvider.provider_id)
    if row is None or row.url_secret_ref is None:
        return NullModelProvider()
    if os.environ.get("ANTHROPIC_CUSTOM_HEADERS"):  # the SDK would add them to every request, another key included
        return NullModelProvider("the environment variable ANTHROPIC_CUSTOM_HEADERS is set; remove it for Sentinel")
    state = ProviderStatusService(session, secrets).state(row, "model_inference", settings.usage_mode)
    if not state.ready:
        return NullModelProvider(f"{state.status}: {state.reason}")
    key = resolve_gated_secret(
        PolicyEngine(session),
        secrets,
        component_id=row.component_id,
        secret_ref=row.url_secret_ref,
        usage_mode=settings.usage_mode,
        purpose="ai_processing",
    )
    return ClaudeProvider(key, settings.ai_model, settings.ai_effort)
