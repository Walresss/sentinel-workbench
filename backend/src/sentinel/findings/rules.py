"""Versioned finding rules (``config/findings/triage.yaml``): rule names, severity rubric, triage order.

Pure functions: the same facts always give the same priority, with one explained reason per factor. A priority orders
the review queue. It is not a severity and says nothing about whether a finding is real.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

Impact = Literal["high", "medium", "low", "none"]
Likelihood = Literal["high", "medium", "low"]
Severity = Literal["critical", "high", "medium", "low", "informational"]
Band = Literal["high", "medium", "low"]
FACTORS = (
    "several_tools", "tool_confidence_high", "tool_confidence_low", "new_in_version", "live_code",
    "current_implementation", "dependency_file", "old_version", "previously_dismissed",
)  # fmt: skip


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Rule(_Frozen):
    category: str
    weight: int = Field(ge=0, le=50)
    taxonomy: list[str]
    detectors: dict[str, str]


class Rubric(_Frozen):
    impact: dict[Impact, str]
    likelihood: dict[Likelihood, str]
    matrix: dict[Impact, dict[Likelihood, Severity]]


class Factor(_Frozen):
    points: int = Field(ge=-50, le=50)
    why: str


class Triage(_Frozen):
    base: int = Field(ge=0, le=100)
    unlisted_rule_weight: int = Field(ge=0, le=50)
    bands: dict[Literal["high", "medium"], int]
    factors: dict[str, Factor]
    dependency_paths: list[str]


class FindingRules(_Frozen):
    schema_version: Literal[1]
    rules: dict[str, Rule]
    severity_rubric: Rubric
    triage: Triage
    revision: str = ""

    @model_validator(mode="after")
    def _complete(self) -> FindingRules:
        if set(self.triage.factors) != set(FACTORS):
            raise ValueError(f"triage factors must be exactly {sorted(FACTORS)}")
        rubric = self.severity_rubric
        if set(rubric.matrix) != set(rubric.impact) or any(
            set(r) != set(rubric.likelihood) for r in rubric.matrix.values()
        ):
            raise ValueError("the severity matrix must cover every impact and likelihood")
        pairs = [(t, d) for rule in self.rules.values() for t, d in rule.detectors.items()]
        if len(pairs) != len(set(pairs)):
            raise ValueError("a detector may belong to one rule only")
        return self

    def canonical(self, tool: str, detector: str) -> str:
        for rule_id, rule in self.rules.items():
            if rule.detectors.get(tool) == detector:
                return rule_id
        return f"{tool}:{detector}"

    def severity(self, impact: Impact, likelihood: Likelihood) -> Severity:
        return self.severity_rubric.matrix[impact][likelihood]


@lru_cache(maxsize=4)
def load_finding_rules(path: Path) -> FindingRules:
    raw = path.read_bytes()
    return FindingRules.model_validate({**yaml.safe_load(raw), "revision": hashlib.sha256(raw).hexdigest()[:16]})


def is_dependency(rules: FindingRules, path: str | None) -> bool:
    return path is not None and any(f"/{part}" in f"/{path}" for part in rules.triage.dependency_paths)


def normalized_confidence(values: list[str]) -> str:
    """The strongest confidence any reporting tool stated; ``unknown`` when none used a known level."""
    known = {v.lower() for v in values}
    return next((level for level in ("high", "medium", "low") if level in known), "unknown")


@dataclass(frozen=True)
class Priority:
    points: int
    band: Band
    reasons: list[dict[str, Any]] = field(default_factory=list)


def prioritize(rules: FindingRules, rule_id: str, facts: set[str]) -> Priority:
    """``facts`` names the factors that hold. Each reason states its points, so the sum can be checked by hand."""
    triage = rules.triage
    rule = rules.rules.get(rule_id)
    weight = rule.weight if rule else triage.unlisted_rule_weight
    why = f"rule {rule_id}" if rule else f"rule {rule_id} has no entry in the rule table"
    reasons: list[dict[str, Any]] = [
        {"factor": "base", "points": triage.base, "why": "starting value of every finding"},
        {"factor": "rule", "points": weight, "why": why},
    ]
    for name in FACTORS:
        if name in facts:
            factor = triage.factors[name]
            reasons.append({"factor": name, "points": factor.points, "why": factor.why})
    points = min(max(sum(int(r["points"]) for r in reasons), 0), 100)
    band: Band = "high" if points >= triage.bands["high"] else "medium" if points >= triage.bands["medium"] else "low"
    return Priority(points, band, reasons)
