"""Proposal schemas and the deterministic output verifier (ADR-030).

The verifier accepts a proposal only if every cited place, quote and record exists and the text claims nothing that the
stored evidence does not show. The claim check is a phrase list: it catches plain wording, not every possible one.
That is why a passed proposal is still only a suggestion that a person has to accept.
"""

from __future__ import annotations

import re
import uuid
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from sentinel.db.models import Finding
from sentinel.findings.service import REPRODUCED, FindingService
from sentinel.validation.project import TEST_FORBIDDEN

LABEL = "ai_generated_assistance"
Text = Annotated[str, Field(min_length=1, max_length=2000)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SourceRef(_Strict):
    type: Literal["source"]
    path: str = Field(min_length=1, max_length=500)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    quote: str = Field(min_length=3, max_length=600, description="exact text of the cited lines, or part of it")


class RecordRef(_Strict):
    type: Literal["finding", "tool_run", "tool_finding"]
    id: uuid.UUID


Refs = Annotated[list[SourceRef | RecordRef], Field(min_length=1, max_length=20)]


class TriageAssessment(_Strict):
    """Explain the evidence of the finding under review and what a reviewer should ask. No verdict."""

    summary: Text
    false_positive_indicators: list[Text] = Field(max_length=10)
    review_questions: list[Text] = Field(min_length=1, max_length=10)
    missing_evidence: list[Text] = Field(max_length=10)
    references: Refs


class Correlation(_Strict):
    """Suggest that findings of this source version share a root cause."""

    finding_ids: list[uuid.UUID] = Field(min_length=2, max_length=20)
    relation: Literal["same_root_cause", "related", "duplicate"]
    explanation: Text
    references: Refs


class Hypothesis(_Strict):
    """Suggest a pattern worth a manual review. It is an idea, not a finding."""

    title: str = Field(min_length=1, max_length=200)
    explanation: Text
    how_to_check: Text
    references: Refs


class TestProposal(_Strict):
    """Suggest a local defensive test. Sentinel stores the text; only a person can request an isolated local run.

    To be runnable it declares ``contract ClaimTest`` with ``test_preconditions()`` and ``test_claim()``. The claim
    test fails with the reason ``SENTINEL_CLAIM_NOT_SHOWN`` when the weakness is not shown. Code under test is
    imported from ``target/<path in the snapshot>``.
    """

    __test__ = False  # not a pytest class

    purpose: Text
    expected_result: Text
    test_source: str = Field(min_length=1, max_length=20_000)
    references: Refs


PROPOSALS: dict[str, type[_Strict]] = {
    "TRIAGE_ASSESSMENT": TriageAssessment,
    "CORRELATION": Correlation,
    "HYPOTHESIS": Hypothesis,
    "TEST_PROPOSAL": TestProposal,
}

# Statements that only evidence outside the model could support.
CONFIRMED = (
    r"\b(?:is|are|was|were|been|has been|have|i|we|this|it)\s+(?:now\s+|fully\s+|been\s+)?"
    r"(?:verified|validated|confirmed|proven|reproduced|exploited|exploitable)\b"
    r"|\bconfirmed\s+(?:vulnerability|bug|exploit|issue)\b"
)
_CLAIMS = re.compile(
    CONFIRMED + r"|\b(?:critical|high|medium|low)[- ]severity\b|\bseverity\s+(?:is|should be|:)"
    r"|\b(?:bounty|eligible|in[- ]scope|payout)\b"
    r"|\b(?:steal|drain|lose|loss(?:es)?)\b[^.]{0,60}(?:\$|\d)|[$€£]\s?\d|\b\d[\d,.]*\s?(?:USD|USDC|USDT|ETH|million)\b",
    re.IGNORECASE,
)
_LINE = re.compile(r"\blines?\s+(\d{1,7})(?:\s*(?:-|to|and)\s*(\d{1,7}))?", re.IGNORECASE)


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    if isinstance(value, dict):
        return [s for k, v in value.items() if k not in ("references", "test_source") for s in _strings(v)]
    return []


def verify(
    service: FindingService, snapshot_id: uuid.UUID, finding: Finding | None, kind: str, arguments: Any
) -> tuple[dict[str, Any], list[str]]:
    """(stored payload, problems). No problem means PASSED: the references are real, not that the advice is right.

    Without a finding the proposal is about the whole source version and must cite the code it is about.
    """
    try:
        proposal = PROPOSALS[kind].model_validate(arguments)
    except ValidationError as exc:
        problems = [f"{'.'.join(str(p) for p in e['loc']) or 'input'}: {e['msg']}" for e in exc.errors()[:8]]
        return {"unparsed": str(arguments)[:4000]}, problems
    payload = proposal.model_dump(mode="json")
    problems = service.check_refs(snapshot_id, finding.id if finding else None, payload["references"])
    if finding is None and not any(r["type"] == "source" for r in payload["references"]):
        problems.append("no line of the source is cited")
    text = "\n".join(_strings(payload))
    if (finding is None or finding.validation_state != REPRODUCED) and (claim := _CLAIMS.search(text)):
        problems.append(f"claims something the evidence does not show: {claim.group()[:80]!r}")
    cited = [(r["line_start"], r["line_end"]) for r in payload["references"] if r["type"] == "source"]
    for m in _LINE.finditer(text):
        first = int(m[1])
        last = int(m[2] or first)
        if not any(start <= first and last <= end for start, end in cited):
            problems.append(f"mentions {m.group()} without citing it")
    if kind == "CORRELATION" and finding is not None:
        named = [{"type": "finding", "id": i} for i in payload["finding_ids"]]
        problems += service.check_refs(snapshot_id, finding.id, named)
        if str(finding.id) not in payload["finding_ids"]:
            problems.append("the group does not contain the finding under review")
        if len(set(payload["finding_ids"])) < len(payload["finding_ids"]):
            problems.append("the group names a finding twice")
    if kind == "TEST_PROPOSAL" and (bad := TEST_FORBIDDEN.search(payload["test_source"])):
        problems.append(f"the test uses a forbidden capability: {bad.group()[:40]!r}")
    return payload, problems
