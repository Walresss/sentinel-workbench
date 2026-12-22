"""Tools a model may call. ``read`` returns stored evidence; ``propose`` files a suggestion. Nothing else exists.

A model sees one source version, and one finding of it unless it reviews the whole source. Every reply is marked as
untrusted data, because source code, comments and tool text may contain instructions written by somebody else.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from sentinel.ai.proposals import PROPOSALS, verify
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.findings.service import FindingService

_MAX_LINES = 400
_MAX_CHARS = 40_000
SOURCE_REVIEW = "source_review"  # the only task without a finding

# task -> the one kind of proposal it may file
TASKS: dict[str, tuple[str, str]] = {
    "finding_review": ("propose_triage_assessment", "TRIAGE_ASSESSMENT"),
    "pattern_review": ("propose_hypothesis", "HYPOTHESIS"),
    "correlation": ("propose_correlation", "CORRELATION"),
    "test_proposal": ("propose_test_case", "TEST_PROPOSAL"),
    SOURCE_REVIEW: ("propose_hypothesis", "HYPOTHESIS"),
}


def _storable(value: Any) -> bool:
    """PostgreSQL stores neither NUL characters nor unpaired surrogates."""
    try:
        text = json.dumps(value, ensure_ascii=False)
        text.encode("utf-8")
    except (TypeError, ValueError):
        return False
    return "\\u0000" not in text


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class NoArgs(_Args):
    pass


class FindingArgs(_Args):
    finding_id: uuid.UUID


class ExcerptArgs(_Args):
    path: str = Field(max_length=500)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)


_READ: dict[str, tuple[type[_Args], str]] = {
    "get_finding": (
        FindingArgs,
        "Stored fields, evidence gaps and tool reports of one finding of this source version.",
    ),
    "list_related_findings": (NoArgs, "Findings of this source version related to the finding under review."),
    "get_source_excerpt": (ExcerptArgs, f"At most {_MAX_LINES} numbered lines of one file of this source version."),
    "list_files": (NoArgs, "Every file of this source version with its size in bytes and its number of lines."),
    "list_findings": (NoArgs, "What the analysis tools reported for this source version. Unconfirmed."),
}
_WHOLE_SOURCE = ("list_files", "get_source_excerpt", "list_findings", "get_finding")
_ONE_FINDING = ("get_finding", "list_related_findings", "get_source_excerpt")


@dataclass
class Toolbox:
    service: FindingService
    snapshot_id: uuid.UUID
    finding_id: uuid.UUID | None
    task: str
    drafts: list[tuple[str, Any]] = field(default_factory=list)  # (kind, raw arguments), verified after the run

    def _readable(self) -> tuple[str, ...]:
        return _WHOLE_SOURCE if self.finding_id is None else _ONE_FINDING

    def specs(self) -> list[dict[str, Any]]:
        specs = [
            {"name": name, "description": _READ[name][1], "input_schema": _READ[name][0].model_json_schema()}
            for name in self._readable()
        ]
        name, kind = TASKS[self.task]
        schema = PROPOSALS[kind]
        return [*specs, {"name": name, "description": schema.__doc__, "input_schema": schema.model_json_schema()}]

    def invoke(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Run one tool. Wrong names and arguments are answered, not raised: the model may correct itself."""
        proposal, kind = TASKS[self.task]
        if name == proposal:
            if not _storable(arguments):
                return {"error": "the proposal contains characters that cannot be stored"}
            self.drafts.append((kind, arguments))
            if self.finding_id is None:  # a long review: the model hears at once what does not hold
                _, problems = verify(self.service, self.snapshot_id, None, kind, arguments)
                if problems:
                    return {"status": "recorded as not usable", "problems": problems}
            return {"status": "recorded for verification and human review"}
        if name not in self._readable():
            return {"error": f"unknown tool {name[:60]!r}"}
        try:
            args = _READ[name][0].model_validate(arguments)
            return {"untrusted_data": self._read(args, name)}
        except ValidationError as exc:
            return {"error": f"invalid arguments: {exc.error_count()} problem(s)"}
        except SentinelError as exc:
            return {"error": exc.safe_message}

    def _read(self, args: _Args, name: str) -> Any:
        if isinstance(args, FindingArgs):
            finding = self.service.get(args.finding_id)
            if finding.snapshot_id != self.snapshot_id:  # the data-flow decision covers this version only
                raise SentinelError(ErrorClass.NOT_FOUND, "finding not found in this source version")
            return self._finding(args.finding_id)
        if isinstance(args, ExcerptArgs):
            lines = self.service.source_lines(self.snapshot_id, args.path)
            stop = min(args.line_end, args.line_start + _MAX_LINES - 1, len(lines))
            numbered = [f"{n}: {lines[n - 1]}" for n in range(args.line_start, stop + 1)]
            return {"path": args.path, "total_lines": len(lines), "text": "\n".join(numbered)[:_MAX_CHARS]}
        if name == "list_files":
            return [
                {"path": path, "bytes": size, "lines": len(self.service.source_lines(self.snapshot_id, path))}
                for path, size in self.service.source_files(self.snapshot_id)
            ]
        if name == "list_findings" or self.finding_id is None:
            return [
                {"finding_id": str(f.id), "rule": f.rule_id, "title": f.title, "path": f.path, "line": f.line_start}
                for f in self.service.findings_of(self.snapshot_id)[:300]
            ]
        related = self.service.detail(self.finding_id).related
        return [
            {"reason": reason, "finding_id": str(f.id), "rule": f.rule_id, "path": f.path, "line": f.line_start}
            for reason, f in related
            if f.snapshot_id == self.snapshot_id
        ]

    def _finding(self, finding_id: uuid.UUID) -> dict[str, Any]:
        detail = self.service.detail(finding_id)
        f = detail.finding
        fields = (
            "rule_id", "category", "title", "path", "line_start", "line_end", "contract_name", "function_name",
            "excerpt", "status", "severity", "confidence", "exploitability", "validation_state",
        )  # fmt: skip
        return {
            "finding_id": str(f.id),
            **{name: getattr(f, name) for name in fields},
            "evidence_gaps": [gap.text for gap in detail.gaps],
            "tool_reports": [
                {"tool_run_id": str(run.id), "tool_finding_id": str(w.id), "tool": run.tool,
                 "version": run.tool_version,
                 "detector": w.detector_id, "tool_severity": w.tool_severity, "description": w.description[:1000]}
                for w, run in detail.sources[:20]
            ],
        }  # fmt: skip
