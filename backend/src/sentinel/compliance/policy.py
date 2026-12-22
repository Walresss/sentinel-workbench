"""Policy engine: may component X be used for purpose P in usage mode M? (ADR-036).

Default deny: unknown ids, PROHIBITED, and gated statuses without a matching non-expired review.
Usage modes: ``personal_non_commercial_research`` (the project's configured context, ADR-036) evaluates a component
against the terms recorded for personal, non-commercial use (``personal_status``; a component without one is held to
its ``commercial_status``, i.e. no relaxation is assumed); ``commercial`` and ``evaluation`` keep their meaning.
``evaluate_flow`` decides whether data derived from several components may go to one destination.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any, Literal

from sqlalchemy.orm import Session

from sentinel.audit import service as audit
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.repositories import ComplianceRepository

UsageMode = Literal["personal_non_commercial_research", "commercial", "evaluation"]
PERSONAL: UsageMode = "personal_non_commercial_research"
Purpose = Literal["fetch", "store", "analyze", "display", "export", "ai_processing"]

_COMMERCIAL_GATES: dict[str, frozenset[str]] = {
    "REQUIRES_PAID_PLAN": frozenset({"paid_plan"}),
    "REQUIRES_AGREEMENT": frozenset({"written_consent", "licence_purchase"}),
    "REVIEW_REQUIRED": frozenset({"legal_review"}),
}


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    obligations: dict[str, Any] = field(default_factory=dict)


def effective_status(component: Any, usage_mode: UsageMode) -> str:
    """The terms status that applies in ``usage_mode`` (personal mode falls back to the commercial status)."""
    if usage_mode == PERSONAL and component.personal_status is not None:
        return str(component.personal_status)
    return str(component.commercial_status)


class PolicyEngine:
    def __init__(self, session: Session, *, today: date | None = None) -> None:
        self._session = session
        self._repo = ComplianceRepository(session)
        self._today = today

    def _on(self) -> date:
        return self._today or datetime.now(UTC).date()

    def evaluate(self, component_id: str, usage_mode: UsageMode, purpose: Purpose) -> Decision:
        component = self._repo.get(component_id)
        if component is None:
            return Decision(False, f"UNKNOWN_COMPONENT: {component_id} is not in the compliance registry")
        status = effective_status(component, usage_mode)
        obligations = dict(component.obligations or {})
        if usage_mode == PERSONAL:
            obligations.update(component.personal_obligations or {})
        if status == "PROHIBITED":
            return Decision(False, f"PROHIBITED: {component_id}")
        if (component.purposes or {}).get(purpose) == "denied":
            return Decision(False, f"PURPOSE_DENIED: {component_id} may not be used for {purpose}")
        if status in ("ALLOWED", "ALLOWED_WITH_OBLIGATIONS"):
            return Decision(True, status, obligations)

        reviews = self._repo.active_review_types(component_id, self._on())
        gate = set(_COMMERCIAL_GATES[status])
        if status == "REVIEW_REQUIRED" and component.kind == "model_api":
            gate.add("data_processing_agreement")
        if reviews & gate:
            return Decision(True, f"{status}: satisfied by review ({', '.join(sorted(reviews & gate))})", obligations)
        if usage_mode in ("evaluation", PERSONAL):
            if not component.evaluation_allowed:
                return Decision(False, f"{status}: {usage_mode} use not permitted by the recorded terms")
            if "operator_acknowledgement" in reviews:
                return Decision(True, f"{status}: {usage_mode} with operator acknowledgement", obligations)
            return Decision(False, f"{status}: {usage_mode} needs an operator_acknowledgement review")
        needed = " or ".join(sorted(gate))
        return Decision(False, f"{status}: {usage_mode} use needs a non-expired {needed} review on record")

    def evaluate_flow(
        self,
        lineage: list[str],
        destination_component_id: str,
        usage_mode: UsageMode,
        purpose: Purpose,
        *,
        sender_confirmed: bool = False,
    ) -> Decision:
        """May data derived from ``lineage`` go to ``destination``? Every component must allow it; default deny.

        A destination outside this machine also needs a reviewed ``data_handling`` record, and source that may not be
        redistributed needs the requesting user's confirmation of the right to send it.
        """
        destination = self._repo.get(destination_component_id)
        decision = self.evaluate(destination_component_id, usage_mode, purpose)
        if destination is None or not decision.allowed:
            return Decision(False, f"destination: {decision.reason}")
        handling = dict(destination.data_handling or {})
        local = handling.get("location") == "local"
        if not local and handling.get("reviewed") is not True:
            return Decision(False, f"destination: data handling of {destination_component_id} has not been reviewed")
        if not lineage:
            return Decision(False, "lineage: the origin of the data is unknown")
        obligations: dict[str, Any] = {}
        for component_id in sorted(set(lineage)):
            source = self.evaluate(component_id, usage_mode, purpose)
            if not source.allowed:
                return Decision(False, f"lineage: {source.reason}")
            if source.obligations.get("no_ai_training") and not local and handling.get("trains_on_inputs") is not False:
                return Decision(False, f"lineage: {component_id} forbids AI training and the destination may train")
            if source.obligations.get("no_redistribution") and not local and not sender_confirmed:
                return Decision(False, f"lineage: {component_id} may not be redistributed without confirmation")
            obligations[component_id] = source.obligations
        return Decision(True, "every component allows the flow", obligations)

    def require(
        self,
        component_id: str,
        usage_mode: UsageMode,
        purpose: Purpose,
        *,
        actor_type: audit.ActorType = "system",
        actor_id: uuid.UUID | None = None,
    ) -> dict[str, Any]:
        decision = self.evaluate(component_id, usage_mode, purpose)
        if not decision.allowed:
            audit.record_durable(  # must survive the caller's rollback
                self._session,
                actor_type=actor_type,
                actor_id=actor_id,
                action="policy.denied",
                object_type="compliance_component",
                object_id=component_id,
                details={"usage_mode": usage_mode, "purpose": purpose, "reason": decision.reason},
            )
            raise SentinelError(ErrorClass.POLICY_BLOCKED, decision.reason)
        return decision.obligations
