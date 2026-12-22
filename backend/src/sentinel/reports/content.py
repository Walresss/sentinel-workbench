"""What an author writes in a report, and the claims check.

Every statement is either backed by stored evidence, which is looked up again, or labelled as an assumption. The
wording checks are phrase lists: they catch plain phrases, not every possible one. A lead still reads every report.
"""

from __future__ import annotations

import re
import uuid
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from sentinel.ai.proposals import CONFIRMED, RecordRef, SourceRef
from sentinel.scope.programs import AMOUNT, Line, Text

# Sections whose statements need a basis, with their headings.
CLAIM_SECTIONS = {
    "summary": "Summary",
    "root_cause": "Root cause",
    "impact": "Impact",
    "severity_rationale": "Severity rationale",
}
_VALIDATED = re.compile(CONFIRMED, re.IGNORECASE)
# Only the programme decides these things.
_PROMISE = re.compile(
    r"\b(?:bounty|bounties|payouts?)\b|\beligible for (?:an? |the )?reward|\bresponse time\b|\bSLA\b"
    r"|\bwill (?:pay|reward|accept|respond)\b",
    re.IGNORECASE,
)


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RunRef(_In):
    """A finished local test of exactly this finding."""

    type: Literal["validation_run"]
    id: uuid.UUID


class Claim(_In):
    text: Text
    basis: Literal["evidence", "assumption"]
    references: list[Annotated[SourceRef | RecordRef | RunRef, Field(discriminator="type")]] = Field(
        default_factory=list, max_length=20
    )

    @model_validator(mode="after")
    def _has_basis(self) -> Claim:
        if self.basis == "evidence" and not self.references:
            raise ValueError("a statement without references must be labelled as an assumption")
        return self


Claims = Annotated[list[Claim], Field(min_length=1, max_length=20)]


class ReportContent(_In):
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=5, max_length=200, pattern=r"^[^\x00]*$")]
    summary: Claims
    root_cause: Claims
    impact: Claims
    severity_rationale: Claims
    program_severity: Line | None = None  # a level named by the programme's own rules
    remediation: list[Text] = Field(min_length=1, max_length=20)  # suggestions, not tested
    limitations: list[Text] = Field(default_factory=list, max_length=20)  # added to the automatic ones

    def claims(self) -> list[tuple[str, Claim]]:
        return [(section, claim) for section in CLAIM_SECTIONS for claim in getattr(self, section)]

    def references(self) -> list[dict[str, Any]]:
        return [ref.model_dump(mode="json") for _, claim in self.claims() for ref in claim.references]


def wording_problems(content: ReportContent, *, reproduced: bool) -> list[str]:
    """Statements a report may never contain, whatever they cite."""
    problems = []
    for text in [content.title, *(c.text for _, c in content.claims()), *content.remediation, *content.limitations]:
        if found := _PROMISE.search(text):
            problems.append(f"only the programme decides about rewards and answers: {found.group()!r}")
        if not reproduced and (found := _VALIDATED.search(text)):
            problems.append(f"no local test has reproduced this finding, but the text says {found.group()!r}")
    for _, claim in content.claims():
        if claim.basis == "evidence" and (found := AMOUNT.search(claim.text)):
            problems.append(f"no stored evidence shows amounts of money; label it as an assumption: {found.group()!r}")
    return problems


def open_points(content: ReportContent, levels: list[str]) -> list[dict[str, str]]:
    """What a draft may lack, but a report under review may not."""
    points = [
        {
            "code": f"{section.upper()}_ONLY_ASSUMED",
            "text": f"The section '{CLAIM_SECTIONS[section]}' rests on assumptions only.",
        }
        for section in ("root_cause", "impact")
        if not any(c.basis == "evidence" for c in getattr(content, section))
    ]
    if levels and content.program_severity is None:
        text = f"Choose a level of the programme: {', '.join(levels)}."
        points.append({"code": "PROGRAM_SEVERITY_MISSING", "text": text})
    return points
