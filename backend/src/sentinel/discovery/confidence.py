"""Deterministic confidence scoring and research eligibility.

Pure functions over observation facts and a versioned rule table: the same inputs always give the same output,
and the result names the observations, rules and rule-table revision it used. AI suggestions are capped and never
corroborate; retracted observations (reorgs) are ignored; on-chain "no code" contradicts a contract claim.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from sentinel.core.errors import ErrorClass, SentinelError

LEVELS = ("HIGH", "MEDIUM", "LOW", "CONFLICT")


class EvidenceRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    base: int = Field(ge=0, le=100)
    cap: int | None = Field(default=None, ge=0, le=100)
    corroborates: bool = True


class Corroboration(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    per_independent_source: int = Field(ge=0, le=50)
    max_score: int = Field(ge=1, le=100)


class AutoAccept(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    min_level: str
    evidence_types: list[str]


class ConfidenceRules(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: int
    levels: dict[str, int]
    evidence: dict[str, EvidenceRule]
    corroboration: Corroboration
    supporting_only: list[str] = Field(default_factory=list)
    auto_accept: AutoAccept
    revision: str = ""

    def level_for(self, score: int) -> str:
        if score >= self.levels["HIGH"]:
            return "HIGH"
        if score >= self.levels["MEDIUM"]:
            return "MEDIUM"
        return "LOW"


def load_rules(path: Path) -> ConfidenceRules:
    raw = path.read_bytes()
    data = yaml.safe_load(raw)
    try:
        rules = ConfidenceRules.model_validate({**data, "revision": hashlib.sha256(raw).hexdigest()[:16]})
    except Exception as exc:  # noqa: BLE001 - surfaced as a configuration error
        raise SentinelError(ErrorClass.INVALID_INPUT, f"confidence_rules.yaml invalid: {type(exc).__name__}") from None
    if rules.schema_version != 1 or set(rules.levels) != {"HIGH", "MEDIUM"}:
        raise SentinelError(ErrorClass.INVALID_INPUT, "confidence_rules.yaml: schema_version 1 with HIGH/MEDIUM levels")
    return rules


@dataclass(frozen=True)
class Fact:
    """The parts of an observation the rules look at."""

    id: uuid.UUID
    evidence_type: str | None
    method: str
    source_component_id: str
    usage_mode: str
    claim: dict[str, Any]
    retracted: bool = False


@dataclass(frozen=True)
class ConfidenceResult:
    level: str
    score: int
    best_evidence_type: str | None
    basis: dict[str, Any]


def score(facts: list[Fact], rules: ConfidenceRules) -> ConfidenceResult:
    active = [f for f in facts if not f.retracted and f.method != "reorg_retraction"]
    code_facts = [f for f in active if f.evidence_type == "onchain_code"]
    establishing = [
        f for f in active if f.evidence_type in rules.evidence and f.evidence_type not in rules.supporting_only
    ]
    used_rules: list[str] = []
    non_ai = [f for f in establishing if rules.evidence[f.evidence_type or ""].corroborates]
    best: str | None = None
    if non_ai:
        best_fact = max(non_ai, key=lambda f: rules.evidence[f.evidence_type or ""].base)
        best = best_fact.evidence_type
        value = rules.evidence[best or ""].base
        used_rules.append(f"base:{best}={value}")
        sources = {(f.source_component_id, f.method) for f in non_ai}
        sources |= {(f.source_component_id, f.method) for f in code_facts if f.claim.get("code_present") is True}
        extra = len(sources) - 1
        if extra > 0:
            bonus = extra * rules.corroboration.per_independent_source
            value = min(rules.corroboration.max_score, value + bonus)
            used_rules.append(f"corroboration:+{bonus} ({extra} independent)")
    elif establishing:
        ai_rule = rules.evidence[establishing[0].evidence_type or ""]
        best = establishing[0].evidence_type
        value = min(ai_rule.base, ai_rule.cap if ai_rule.cap is not None else ai_rule.base)
        used_rules.append(f"base:{best}={value} (capped, never corroborates)")
    else:
        value = 0
        used_rules.append("no establishing evidence")
    level = rules.level_for(value)
    if best and not rules.evidence[best].corroborates:
        level = "LOW"
    latest_code = code_facts[-1] if code_facts else None
    if latest_code is not None and latest_code.claim.get("code_present") is False and establishing:
        level = "CONFLICT"
        used_rules.append("contradiction:no code at address")
    basis = {
        "rules_revision": rules.revision,
        "observation_ids": [str(f.id) for f in active],
        "ignored_retracted": [str(f.id) for f in facts if f.retracted],
        "rules": used_rules,
    }
    return ConfidenceResult(level, value, best, basis)


def review_status(current: str, result: ConfidenceResult, rules: ConfidenceRules) -> str:
    """Automatic review status; human decisions (confirmed/rejected) are never overridden."""
    if current in ("confirmed", "rejected"):
        return current
    if result.level == "CONFLICT":
        return "conflict"
    order = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
    if (
        order.get(result.level, 0) >= order.get(rules.auto_accept.min_level, 3)
        and result.best_evidence_type in rules.auto_accept.evidence_types
    ):
        return "auto_accepted"
    return "candidate"


def eligibility(
    *,
    review: str,
    level: str,
    chain_enabled: bool,
    contract_kind: str,
    usage_modes: set[str],
) -> tuple[str, str]:
    if review == "rejected":
        return "EXCLUDED", "rejected by a human reviewer"
    if not chain_enabled:
        return "CHAIN_DISABLED", "the chain is not enabled in the chain registry"
    if contract_kind in ("eoa", "not_deployed"):
        return "NOT_A_CONTRACT", f"on-chain check found no contract code ({contract_kind})"
    if level == "CONFLICT" or review == "conflict":
        return "NEEDS_REVIEW", "contradicting evidence needs human review"
    if usage_modes and usage_modes <= {"evaluation"}:
        return "EVALUATION_ONLY", "all supporting evidence was collected in evaluation mode"
    if review in ("auto_accepted", "confirmed"):
        return "ELIGIBLE", f"{review} with {level} confidence"
    if level in ("HIGH", "MEDIUM"):
        return "NEEDS_REVIEW", f"{level} confidence candidate awaiting human confirmation"
    return "INSUFFICIENT_EVIDENCE", "LOW confidence: corroborating evidence required"
