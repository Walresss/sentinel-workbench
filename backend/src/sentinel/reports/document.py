"""The report document (deterministic JSON) and its Markdown form.

The document is built once per revision and stored. Both exports are pure functions of the stored document and the
review status, so exporting the same revision again gives the same bytes. Text of tools, sources and people is shown
as text: Markdown, HTML and invisible control characters in it have no effect.
"""

from __future__ import annotations

import json
import re
import unicodedata
from datetime import UTC
from typing import Any

from sentinel.analysis.service import redacted
from sentinel.core.evm import to_checksum
from sentinel.db.models import BountyProgram, ProgramAsset, ProgramPolicy, ReportDraft, ScopeDecision, ValidationRun
from sentinel.findings.service import REPRODUCED, FindingDetail
from sentinel.reports.content import CLAIM_SECTIONS, ReportContent
from sentinel.validation.evidence import LIVE_TARGET, assumptions, conclusions

SCHEMA = "sentinel.disclosure-report/1"
STATUS_NOTES = {
    "draft": "DRAFT. Not reviewed, not approved, not submitted.",
    "in_review": "IN REVIEW. Not approved, not submitted.",
    "approved": "APPROVED INTERNALLY. Sentinel has not submitted it; only a person can do that.",
    "withdrawn": "WITHDRAWN. Do not use.",
}
UNCONFIRMED = "UNCONFIRMED. No local test has reproduced this finding. It is not a validated vulnerability."
_FIXED_LIMITATIONS = [
    "The programme alone decides about scope, severity and acceptance. This report promises nothing about them.",
    "Programme rules change. They must be read again at the official source before anything is submitted.",
]


def build(
    report: ReportDraft,
    content: ReportContent,
    detail: FindingDetail,
    program: BountyProgram,
    policy: ProgramPolicy,
    asset: ProgramAsset,
    scope: ScopeDecision,
    run: ValidationRun | None,
    lineage: list[str],
) -> dict[str, Any]:
    finding, contract, snapshot = detail.finding, detail.contract, detail.snapshot
    sections: dict[str, list[dict[str, Any]]] = {name: [] for name in CLAIM_SECTIONS}
    for number, (section, claim) in enumerate(content.claims(), start=1):
        sections[section].append({"id": f"C{number}", **claim.model_dump(mode="json")})
    claims = [c for rows in sections.values() for c in rows]
    document: dict[str, Any] = {
        "schema": SCHEMA,
        "report_id": str(report.id),
        "revision": report.revision,
        "title": content.title,
        "validation_state": finding.validation_state,
        "confirmed_by_local_test": finding.validation_state == REPRODUCED,
        "program": {
            "name": program.name,
            "operator": program.operator,
            "platform": program.platform,
            "rules_source": policy.source_url,
            "rules_version": policy.version,
            "rules_sha256": policy.content_sha256.hex(),
            "rules_read_at": _utc(policy.checked_at),
            "disclosure_channel": policy.disclosure_channel,
            "disclosure_rules": policy.disclosure_rules,
        },
        "scope": {
            "membership": scope.membership,
            "local_testing": scope.result,
            "reason": scope.reason,
            "decision_id": str(scope.id),
            "decided_at": _utc(scope.decided_at),
            "named_as": asset.label,
            "named_in": asset.source_note,
        },
        "affected_asset": {
            "chain_id": contract.chain_id,
            "address": to_checksum(contract.address),
            "contract_name": finding.contract_name or snapshot.contract_name,
            "function": finding.function_name,
            "deployed_code_hash": f"0x{contract.code_hash.hex()}" if contract.code_hash else None,
            "source_snapshot_id": str(snapshot.id),
            "source_bundle_sha256": snapshot.bundle_sha256.hex(),
            "source_match": snapshot.match_type,
            "compiler_version": snapshot.compiler_version,
        },
        "finding": {
            "id": str(finding.id),
            "revision": finding.revision,
            "rule": finding.rule_id,
            "category": finding.category,
            "taxonomy": finding.taxonomy_refs,
            "status": finding.status,
            "severity": finding.severity,
            "severity_basis": finding.severity_basis,
            "confidence": finding.confidence,
            "exploitability": finding.exploitability,
            "path": finding.path,
            "line_start": finding.line_start,
            "line_end": finding.line_end,
            "excerpt": finding.excerpt,
            "tools": [
                {"tool": r.tool, "version": r.tool_version, "detector": w.detector_id, "run_id": str(r.id)}
                for w, r in detail.sources
            ],
        },
        "sections": sections,
        "severity": {
            "sentinel": finding.severity,
            "program_level": content.program_severity,
            "program_rules": policy.severity_rules,
            "program_notes": policy.severity_notes,
        },
        "local_test": _local_test(run),
        "remediation": content.remediation,
        "limitations": [*_FIXED_LIMITATIONS, *(gap.text for gap in detail.gaps), *content.limitations],
        "claims_check": {
            "total": len(claims),
            "backed_by_evidence": sum(c["basis"] == "evidence" for c in claims),
            "assumptions": [c["id"] for c in claims if c["basis"] == "assumption"],
        },
        "ai_assistance_in_finding": any(c.ai_output_id is not None for c in detail.changes),
        "data_components": lineage,
    }
    return dict(redacted(document))


def _utc(moment: Any) -> str:
    return f"{moment.astimezone(UTC):%Y-%m-%dT%H:%M:%SZ}"


def _local_test(run: ValidationRun | None) -> dict[str, Any]:
    if run is None:
        return {"result": "NOT_RUN", "reason": "No local test of this finding exists.", "live_target": LIVE_TARGET}
    proves, limits = conclusions(run, run.result)
    return {
        "run_id": str(run.id),
        "result": run.result or "NOT_FINISHED",
        "reason": run.result_reason,
        "live_target": LIVE_TARGET,
        "statement": run.statement,
        "preconditions": run.preconditions,
        "assumptions": assumptions(run.subject_kind),
        "proves": proves,
        "does_not_prove": limits,
        "framework": run.framework,
        "framework_version": run.framework_version,
        "compiler_version": run.compiler_version,
        "image_digest": run.image_digest,
        "command": run.argv,
        "network": run.network,
        "broadcast": run.broadcast,
        "test_sha256": run.test_sha256.hex(),
        "evidence_artifact_id": str(run.evidence_artifact_id) if run.evidence_artifact_id else None,
    }


def to_bytes(value: Any) -> bytes:
    return (json.dumps(value, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8", "backslashreplace")


def as_json(document: dict[str, Any], status: str) -> bytes:
    return to_bytes({"review_status": status, "status_note": STATUS_NOTES[status], "report": document})


# --- Markdown -------------------------------------------------------------------------------------------------------

_HIDDEN = ("Cc", "Cf", "Cs", "Co", "Zl", "Zp")


def _visible(text: str) -> str:
    """Control and direction characters could show a reader something else than what is stored."""
    return "".join(f"[U+{ord(c):04X}]" if unicodedata.category(c) in _HIDDEN and c not in "\n\t" else c for c in text)


def _line(value: Any) -> str:
    return " ".join(_visible("not known" if value is None else str(value)).split())


def _t(value: Any) -> str:
    """Plain text on one line; nothing in it becomes Markdown, HTML or a link."""
    text = re.sub(r"([\\`*_{}\[\]<>#|~&@])", r"\\\1", _line(value))
    return text.replace("://", "\\://").replace("www.", "www\\.")


def _fence(text: str, shortest: int) -> str:
    return "`" * max(shortest, max((len(m) for m in re.findall(r"`+", text)), default=0) + 1)


def _c(value: Any) -> str:
    """Inline code; the fence is longer than any run of backticks inside."""
    text = _line(value)
    fence = _fence(text, 1)
    return f"{fence} {text} {fence}" if "`" in text else f"`{text}`"


def _block(text: str) -> list[str]:
    fence = _fence(text, 3)
    return [f"{fence}text", *_visible(text).split("\n"), fence]


def _place(where: dict[str, Any]) -> str:
    return _c(f"{where['path']}:{where['line_start']}-{where['line_end']}" if where["path"] else None)


def _ref(ref: dict[str, Any]) -> str:
    if ref["type"] == "source":
        return f"{_place(ref)} {_c(ref['quote'])}"
    return f"{ref['type'].replace('_', ' ')} {_c(ref['id'])}"


def _claims(document: dict[str, Any], section: str) -> list[str]:
    lines = [f"## {CLAIM_SECTIONS[section]}", ""]
    for claim in document["sections"][section]:
        lines.append(f"- **{claim['id']}, {claim['basis']}:** {_t(claim['text'])}")
        lines += [f"  - Evidence: {_ref(ref)}" for ref in claim["references"]]
    return [*lines, ""]


def _test_lines(test: dict[str, Any]) -> list[str]:
    lines = ["## Local test", "", f"- Result: **{_t(test['result'])}** {_t(test['reason'])}".rstrip()]
    if "run_id" in test:
        lines += [
            f"- Statement tested: {_t(test['statement'])}",
            *(f"- Precondition: {_t(x)}" for x in test["preconditions"]),
            *(f"- Assumption: {_t(x)}" for x in test["assumptions"]),
            f"- Command: {_c(' '.join(test['command']))}, network: {_t(test['network'])}, nothing is broadcast",
            f"- Framework: {_t(test['framework'])} {_t(test['framework_version'])},"
            f" compiler {_t(test['compiler_version'])}, image {_c(test['image_digest'])}",
            f"- Test SHA-256: {_c(test['test_sha256'])}, run {_c(test['run_id'])}",
            f"- Proves: {_t(test['proves'])}",
            *(f"- Does not prove: {_t(x)}" for x in test["does_not_prove"]),
        ]
    return [*lines, "- No live deployment was tested.", ""]


def as_markdown(document: dict[str, Any], status: str) -> bytes:
    finding, asset, check = document["finding"], document["affected_asset"], document["claims_check"]
    program, scope, severity = document["program"], document["scope"], document["severity"]
    out = [f"# {_t(document['title'])}", "", f"> **{STATUS_NOTES[status]}**"]
    if not document["confirmed_by_local_test"]:
        out += [">", f"> **{UNCONFIRMED}**"]
    out += ["", f"Report {_c(document['report_id'])}, revision {document['revision']}.", ""]
    out += _claims(document, "summary")
    out += [
        "## Affected asset",
        "",
        f"- Contract: {_c(asset['address'])} on chain {asset['chain_id']}, {_t(asset['contract_name'])}",
        f"- Function: {_t(asset['function'])}",
        f"- Programme: {_t(program['name'])} of {_t(program['operator'])}, rules version {program['rules_version']}",
        f"- Scope: {_t(scope['membership'])}, named as {_t(scope['named_as'])}. {_t(scope['named_in'])}",
        f"- Rules source: {_c(program['rules_source'])}, first read {_t(program['rules_read_at'])}",
        f"- Scope decided for this report: {_t(scope['decided_at'])}, decision {_c(scope['decision_id'])}",
        f"- Deployed code hash: {_c(asset['deployed_code_hash'])}",
        "",
        "## Source references",
        "",
        f"- Source version {_c(asset['source_snapshot_id'])}, bundle SHA-256 {_c(asset['source_bundle_sha256'])},"
        f" compiler {_t(asset['compiler_version'])}",
        f"- Place: {_place(finding)}",
        *(
            f"- Reported by {_t(tool['tool'])} {_t(tool['version'])}, detector {_c(tool['detector'])}"
            for tool in finding["tools"]
        ),
        "",
        *_block(finding["excerpt"]),
        "",
    ]
    out += _claims(document, "root_cause") + _claims(document, "impact") + _test_lines(document["local_test"])
    out += ["## Remediation", "", "These are suggestions. They have not been tested.", ""]
    out += [*(f"- {_t(x)}" for x in document["remediation"]), "", *_claims(document, "severity_rationale")]
    out += [
        f"Rating in Sentinel: {_t(severity['sentinel'])}. Level of the programme's rules as the author reads them:"
        f" {_t(severity['program_level'] or 'not chosen')}. The programme decides.",
        "",
        "## Limitations",
        "",
        *(f"- {_t(x)}" for x in document["limitations"]),
        "",
        "## Claims and evidence",
        "",
        f"{check['backed_by_evidence']} of {check['total']} statements cite stored evidence."
        f" Assumptions: {', '.join(check['assumptions']) or 'none'}.",
        "",
        "## Disclosure",
        "",
        f"- Official channel: {_t(program['disclosure_channel'])}",
        f"- Rules: {_t(program['disclosure_rules'])}",
        "- Source excerpts belong to their authors. Pass them on only as part of this report.",
    ]
    return ("\n".join(out) + "\n").encode("utf-8", "backslashreplace")


RENDERERS = {"markdown": as_markdown, "json": as_json}
