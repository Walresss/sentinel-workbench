"""Provider status per (provider, capability) — computed, never stored.

Order of evaluation (policy before credentials): compliance policy -> implemented adapter -> operator enable flag
-> endpoint/secret presence -> circuit breaker. A provider blocked by policy never has its secret looked up.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from sqlalchemy.orm import Session

from sentinel.compliance.policy import PolicyEngine, Purpose, UsageMode, effective_status
from sentinel.db.models import ProviderConfig
from sentinel.db.repositories import ComplianceRepository, ProviderRepository
from sentinel.secrets import SecretProvider


class ProviderStatus(StrEnum):
    READY = "READY"
    NOT_CONFIGURED = "NOT_CONFIGURED"
    NOT_IMPLEMENTED = "NOT_IMPLEMENTED"
    BLOCKED_TERMS_UNVERIFIED = "BLOCKED_TERMS_UNVERIFIED"
    BLOCKED_REQUIRES_PLAN = "BLOCKED_REQUIRES_PLAN"
    BLOCKED_REQUIRES_AGREEMENT = "BLOCKED_REQUIRES_AGREEMENT"
    BLOCKED_PROHIBITED = "BLOCKED_PROHIBITED"
    EVALUATION_ONLY = "EVALUATION_ONLY"
    DISABLED_BY_OPERATOR = "DISABLED_BY_OPERATOR"
    DEGRADED = "DEGRADED"


_BLOCKED_BY_STATUS = {
    "REVIEW_REQUIRED": ProviderStatus.BLOCKED_TERMS_UNVERIFIED,
    "REQUIRES_PAID_PLAN": ProviderStatus.BLOCKED_REQUIRES_PLAN,
    "REQUIRES_AGREEMENT": ProviderStatus.BLOCKED_REQUIRES_AGREEMENT,
    "PROHIBITED": ProviderStatus.BLOCKED_PROHIBITED,
}
_NEEDS_ENDPOINT = (
    "jsonrpc", "defillama", "sourcify", "anthropic", "etherscan", "coingecko", "defillama_adapters",
)  # fmt: skip
_HOW_TO_ENABLE = {
    ProviderStatus.BLOCKED_TERMS_UNVERIFIED: (
        "record an operator_acknowledgement (personal use) or a legal_review for component {component}"
    ),
    ProviderStatus.BLOCKED_REQUIRES_PLAN: "record a paid_plan review for component {component}",
    ProviderStatus.BLOCKED_REQUIRES_AGREEMENT: "record a written_consent or licence_purchase for component {component}",
    ProviderStatus.BLOCKED_PROHIBITED: "not possible: component {component} is prohibited",
    ProviderStatus.EVALUATION_ONLY: "commercial use needs a review for component {component}",
    ProviderStatus.DISABLED_BY_OPERATOR: "set enabled: true for {provider} in config/providers.yaml",
    ProviderStatus.NOT_IMPLEMENTED: "no adapter exists for {provider} in this release",
    ProviderStatus.NOT_CONFIGURED: "store it on the page Providers, or set SENTINEL_SECRET__{secret}",
    ProviderStatus.DEGRADED: "wait for the circuit breaker to close or run a health check",
}


@dataclass(frozen=True)
class ProviderState:
    provider_id: str
    capability: str
    chain_id: int | None
    component_id: str
    adapter: str
    status: ProviderStatus
    reason: str
    how_to_enable: str | None
    priority: int
    last_health_at: datetime | None
    last_health_status: str | None

    @property
    def ready(self) -> bool:
        return self.status is ProviderStatus.READY


def purpose_of(row: ProviderConfig) -> Purpose:
    """What a provider is used for: a model receives data, every other provider delivers it."""
    return "ai_processing" if "model_inference" in row.capabilities else "fetch"


def has_endpoint(row: ProviderConfig, secrets: SecretProvider) -> bool:
    if row.base_url:
        return True
    return row.url_secret_ref is not None and secrets.get(row.url_secret_ref) is not None


class ProviderStatusService:
    def __init__(self, session: Session, secrets: SecretProvider, *, now: datetime | None = None) -> None:
        self._policy = PolicyEngine(session)
        self._compliance = ComplianceRepository(session)
        self._providers = ProviderRepository(session)
        self._secrets = secrets
        self._now = now

    def state(self, row: ProviderConfig, capability: str, usage_mode: UsageMode) -> ProviderState:
        status, reason = self._evaluate(row, usage_mode)
        hint = _HOW_TO_ENABLE.get(status)
        how = (
            hint.format(component=row.component_id, provider=row.id, secret=(row.url_secret_ref or "").upper())
            if hint
            else None
        )
        return ProviderState(
            provider_id=row.id,
            capability=capability,
            chain_id=row.chain_id,
            component_id=row.component_id,
            adapter=row.adapter,
            status=status,
            reason=reason,
            how_to_enable=how,
            priority=row.priority,
            last_health_at=row.last_health_at,
            last_health_status=row.last_health_status,
        )

    def _evaluate(self, row: ProviderConfig, usage_mode: UsageMode) -> tuple[ProviderStatus, str]:
        purpose = purpose_of(row)
        decision = self._policy.evaluate(row.component_id, usage_mode, purpose)
        if not decision.allowed:
            component = self._compliance.get(row.component_id)
            status = effective_status(component, usage_mode) if component else "PROHIBITED"
            if usage_mode == "commercial" and self._policy.evaluate(row.component_id, "evaluation", purpose).allowed:
                return ProviderStatus.EVALUATION_ONLY, decision.reason
            return _BLOCKED_BY_STATUS.get(status, ProviderStatus.BLOCKED_PROHIBITED), decision.reason
        if row.adapter == "not_implemented":
            return ProviderStatus.NOT_IMPLEMENTED, "policy allows it, but no adapter is implemented"
        if not row.enabled:
            return ProviderStatus.DISABLED_BY_OPERATOR, "disabled in config/providers.yaml"
        if row.adapter in _NEEDS_ENDPOINT and not has_endpoint(row, self._secrets):
            return (
                ProviderStatus.NOT_CONFIGURED,
                f"no credential: secret '{row.url_secret_ref}' is not set or cannot be read",
            )
        now = self._now or datetime.now(UTC)
        if row.circuit_open_until is not None and row.circuit_open_until > now:
            return ProviderStatus.DEGRADED, (
                f"circuit open until {row.circuit_open_until.isoformat()} after "
                f"{row.consecutive_failures} consecutive failures"
            )
        return ProviderStatus.READY, decision.reason

    def all_states(self, usage_mode: UsageMode, *, chain_id: int | None = None) -> list[ProviderState]:
        return [
            self.state(row, capability, usage_mode)
            for row in self._providers.search(chain_id=chain_id)
            for capability in row.capabilities
        ]

    def candidates(
        self, capability: str, chain_id: int, usage_mode: UsageMode, allowlist: list[str] | None
    ) -> tuple[list[ProviderState], list[ProviderState]]:
        """(ready providers in priority order, skipped providers with their status) for a capability on a chain."""
        ready: list[ProviderState] = []
        skipped: list[ProviderState] = []
        for row in self._providers.search(chain_id=chain_id):
            if capability not in row.capabilities:
                continue
            state = self.state(row, capability, usage_mode)
            if allowlist is not None and row.id not in allowlist:
                skipped.append(
                    ProviderState(
                        **{**state.__dict__, "reason": f"not in campaign provider_allowlist ({state.status})"}
                    )
                )
            elif state.ready:
                ready.append(state)
            else:
                skipped.append(state)
        return sorted(ready, key=lambda s: s.priority), skipped
