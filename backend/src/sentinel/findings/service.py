"""Finding review (ADR-040): read models with evidence gaps, and every human decision on a finding.

Each decision is made by a signed-in user. It locks the finding, checks the state machine and writes an insert-only
``finding_change`` row (or the decision's own row) and an audit event in the same transaction. There is no entry point
for a worker or a model.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any, Literal
from urllib.parse import urlsplit

from sentinel.audit import service as audit
from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal, require_user
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import (
    Approval,
    Contract,
    Finding,
    FindingAnnotation,
    FindingChange,
    FindingLink,
    KnownIssueMatch,
    SourceSnapshot,
    ToolFinding,
    ToolRun,
)
from sentinel.db.repositories import Page, ValidationRepository
from sentinel.findings.ingest import FindingStore
from sentinel.findings.locate import SourceIndex
from sentinel.findings.rules import Impact, Likelihood
from sentinel.scope.gate import ScopeService

ASSESSMENT = "unconfirmed_finding"
_TOOL_COMPONENTS = {"sentinel-lexical": "internal:lexical-analyzer", "slither": "tool:slither"}
REPRODUCED = "REPRODUCED_LOCALLY"
CONFIRMED = ("validated_in_test", "report_ready")
_SERIOUS = ("high", "critical")

# Which status may follow which. Further guards (reproduction, severity, duplicate target, lead) are in `transition`.
TRANSITIONS: dict[str, frozenset[str]] = {
    "new": frozenset({"needs_review", "likely_false_positive", "duplicate_candidate"}),
    "needs_review": frozenset({"likely_false_positive", "needs_validation", "duplicate_candidate", "rejected"}),
    "likely_false_positive": frozenset({"needs_review", "rejected"}),
    "needs_validation": frozenset({"needs_review", "validated_in_test", "likely_false_positive", "rejected"}),
    "validated_in_test": frozenset({"needs_review", "report_ready", "duplicate_candidate"}),
    "duplicate_candidate": frozenset({"needs_review", "rejected"}),
    "rejected": frozenset({"needs_review"}),
    "report_ready": frozenset({"needs_review"}),
}


@dataclass(frozen=True)
class Gap:
    code: str
    text: str
    annotation_id: uuid.UUID | None = None


@dataclass(frozen=True)
class FindingDetail:
    finding: Finding
    contract: Contract
    snapshot: SourceSnapshot
    sources: list[tuple[ToolFinding, ToolRun]]
    gaps: list[Gap]
    related: list[tuple[str, Finding]]
    duplicates: list[Finding]
    links: list[FindingLink]
    changes: list[FindingChange]
    annotations: list[FindingAnnotation]
    known_issues: list[KnownIssueMatch]


def _invalid(message: str) -> SentinelError:
    return SentinelError(ErrorClass.INVALID_INPUT, message)


def _conflict(message: str) -> SentinelError:
    return SentinelError(ErrorClass.CONFLICT, message)


def _quoted(quote: Any, lines: list[str]) -> bool:
    text, wanted = " ".join(" ".join(lines).split()), " ".join(str(quote).split())
    return bool(wanted) and wanted in text


class FindingService(FindingStore):
    # --- read models ----------------------------------------------------------------------------------------------
    def get(self, finding_id: uuid.UUID) -> Finding:
        finding = self._repo.get(finding_id)
        if finding is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "finding not found")
        return finding

    def page(
        self, filters: dict[str, Any], *, chain_id: int | None, current_only: bool, limit: int, cursor: str | None
    ) -> Page[tuple[Finding, Contract]]:
        position = None
        if cursor is not None:
            try:
                points, _, last = cursor.partition(":")
                position = (int(points), uuid.UUID(last))
            except ValueError:
                raise _invalid("invalid cursor") from None
        return self._repo.page(filters, chain_id=chain_id, current_only=current_only, limit=limit, cursor=position)

    def groups(
        self, by: Literal["rule", "function", "code"], contract_id: uuid.UUID | None, limit: int
    ) -> list[dict[str, Any]]:
        return self._repo.groups(by, contract_id=contract_id, limit=limit)

    def detail(self, finding_id: uuid.UUID) -> FindingDetail:
        finding = self.get(finding_id)
        contract, snapshot = self._contract(finding.contract_id), self._snapshot(finding.snapshot_id)
        sources = [(warning, run) for _, warning, run in self._repo.sources([finding.id])]
        annotations = self._repo.annotations_of(finding.id)
        return FindingDetail(
            finding=finding,
            contract=contract,
            snapshot=snapshot,
            sources=sources,
            gaps=self._gaps(
                finding,
                contract,
                snapshot,
                [run for _, run in sources],
                annotations,
                ScopeService(self._s).preview(contract.id).result,
                ValidationRepository(self._s).newest_result(finding.id),
            ),
            related=self._repo.related(finding, limit=20),
            duplicates=self._repo.duplicates_of(finding.id),
            links=self._repo.links_of(finding.id),
            changes=self._repo.changes_of(finding.id),
            annotations=annotations,
            known_issues=self._repo.known_issues_of(finding.id),
        )

    @staticmethod
    def _gaps(
        finding: Finding,
        contract: Contract,
        snapshot: SourceSnapshot,
        runs: list[ToolRun],
        annotations: list[FindingAnnotation],
        scope: str,
        newest_result: str | None,
    ) -> list[Gap]:
        """What is not known. Computed on every read from stored facts, so a closed gap disappears by itself."""
        checks = [
            ("NOT_REPRODUCED", finding.validation_state != REPRODUCED,
             "No local test has reproduced this. It is a tool or analyst claim, not a confirmed vulnerability."),
            ("ONLY_TEXT_MATCH", {r.tool for r in runs} == {"sentinel-lexical"},
             "Only the built-in text scanner reports this. No tool analysed control flow or data flow."),
            ("NO_TOOL_EVIDENCE", not runs, "No tool reports this; it rests on an analyst's statement."),
            ("PARTIAL_TOOL_RUN", any(r.status == "COMPLETED_WITH_ERRORS" for r in runs),
             "A reporting tool did not process the whole source."),
            ("LOCATION_UNKNOWN", finding.path is None, "No tool gave a location inside the stored source."),
            ("FUNCTION_UNKNOWN", finding.path is not None and finding.function_name is None,
             "The cited code is outside any function, or the function could not be determined."),
            ("SOURCE_NOT_MATCHED_TO_BYTECODE", snapshot.match_type == "manual_upload",
             "The source was uploaded by an operator and has not been compared with the deployed bytecode."),
            ("DEPLOYMENT_UNKNOWN", contract.code_hash is None, "No code has been observed at the contract address."),
            ("SOURCE_SUPERSEDED", contract.latest_snapshot_id != snapshot.id,
             "A newer source version of this contract is stored."),
            ("SEVERITY_UNRATED", finding.severity == "unrated", "No analyst has rated the severity."),
            ("EXPLOITABILITY_NOT_ASSESSED", finding.exploitability == "not_assessed",
             "No analyst has assessed whether this can be exploited."),
            ("SCOPE_NOT_CONFIRMED", scope != "IN_SCOPE",
             f"No current, approved programme rules permit local testing of this contract (gate: {scope})."),
            ("VALIDATION_DISAGREES", newest_result not in (None, finding.validation_state),
             f"The newest local test says {newest_result}, but the confirmed status still rests on an earlier one."),
            ("LIVE_STATE_NOT_ASSESSED", True,
             "Sentinel never tests a live deployment. Balances, configuration and permissions there are not assessed."),
        ]  # fmt: skip
        gaps = [Gap(code, text) for code, missing, text in checks if missing]
        return gaps + [Gap("ANALYST_GAP", a.body, a.id) for a in _open_gaps(annotations)]

    def lineage(self, snapshot: SourceSnapshot) -> list[str]:
        """Compliance components behind everything stored about this source version (the input of a policy check)."""
        tools = self._repo.tools_of_snapshot(snapshot.id)
        components = {_TOOL_COMPONENTS.get(tool, f"tool:{tool}") for tool in tools}
        return sorted(components | {snapshot.source_component_id, "internal:finding-intelligence"})

    def source_lines(self, snapshot_id: uuid.UUID, path: str) -> list[str]:
        """Lines of one file of a source version, numbered as the tools count them; [] if unknown."""
        found = self._files(snapshot_id, {path})
        return found[path].split("\n") if path in found else []

    def source_files(self, snapshot_id: uuid.UUID) -> list[tuple[str, int]]:
        """(path, bytes) of every file of a source version."""
        self._snapshot(snapshot_id)
        return [(f.path, f.size_bytes) for f in self._contracts.files_of(snapshot_id)]

    def snapshot(self, snapshot_id: uuid.UUID) -> SourceSnapshot:
        return self._snapshot(snapshot_id)

    def findings_of(self, snapshot_id: uuid.UUID) -> list[Finding]:
        return self._repo.of_snapshot(snapshot_id)

    def check_refs(self, snapshot_id: uuid.UUID, finding_id: uuid.UUID | None, refs: list[dict[str, Any]]) -> list[str]:
        """Problems with cited evidence: every reference must exist and belong to this source version.

        Records of tools count only for the finding they belong to.
        """
        problems: list[str] = []
        files: dict[str, list[str]] = {}
        sources = self._repo.sources([finding_id] if finding_id else [])
        owned = {"tool_run": {run.id for _, _, run in sources}, "tool_finding": {w.id for _, w, _ in sources}}
        for ref in refs:
            kind = ref["type"]
            if kind == "source":
                path, start, end = str(ref["path"]), int(ref["line_start"]), int(ref["line_end"])
                if path not in files:
                    files[path] = self.source_lines(snapshot_id, path)
                if not 1 <= start <= end <= len(files[path]):
                    problems.append(f"source {path}:{start}-{end} does not exist in the snapshot")
                elif ref.get("quote") is not None and not _quoted(ref["quote"], files[path][start - 1 : end]):
                    problems.append(f"the quote is not the text of {path}:{start}-{end}")
                continue
            ref_id = uuid.UUID(str(ref["id"]))
            if kind == "finding":
                other = self._repo.get(ref_id)
                exists = other is not None and other.snapshot_id == snapshot_id
            else:
                exists = ref_id in owned.get(kind, set())
            if not exists:
                problems.append(f"{kind} {ref_id} does not exist or does not belong here")
        return problems

    # --- helpers of human decisions -------------------------------------------------------------------------------
    def human(self, principal: Principal, permission: Permission) -> uuid.UUID:
        return require_user(self._s, principal, permission)

    def _open(self, finding_id: uuid.UUID, expected_revision: int) -> Finding:
        finding = self._repo.get_for_update(finding_id)
        if finding is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "finding not found")
        if finding.revision != expected_revision:
            raise _conflict(f"the finding changed meanwhile (revision {finding.revision}); reload and decide again")
        return finding

    def _accepted_proposal(self, ai_output_id: uuid.UUID | None, finding_ids: tuple[uuid.UUID, ...]) -> None:
        if ai_output_id is None:
            return
        output = self._repo.ai_output(ai_output_id)
        if output is None or output.review_status != "accepted" or output.finding_id not in finding_ids:
            raise _invalid("ai_output_id must name an accepted proposal for this finding")

    def _valid_refs(self, finding: Finding, refs: list[dict[str, Any]]) -> None:
        problems = self.check_refs(finding.snapshot_id, finding.id, refs)
        if problems:
            raise _invalid("; ".join(problems[:5]))

    def _changed(
        self,
        finding: Finding,
        by: uuid.UUID,
        changes: list[tuple[str, str, str, dict[str, Any]]],
        reason: str,
        *,
        evidence_refs: list[dict[str, Any]],
        ai_output_id: uuid.UUID | None,
        approval_id: uuid.UUID | None = None,
    ) -> Finding:
        self._accepted_proposal(ai_output_id, (finding.id,))
        self._valid_refs(finding, evidence_refs)
        for name, old, new, detail in changes:
            self._repo.add(
                FindingChange(
                    finding_id=finding.id,
                    field=name,
                    from_value=old,
                    to_value=new,
                    reason=reason,
                    detail=detail,
                    evidence_refs=evidence_refs,
                    ai_output_id=ai_output_id,
                    approval_id=approval_id,
                    changed_by=by,
                )
            )
        finding.revision += 1
        finding.updated_at = datetime.now(UTC)
        details = {
            "changes": [{"field": name, "from": old, "to": new} for name, old, new, _ in changes],
            "reason": reason,
            "ai_output_id": str(ai_output_id) if ai_output_id else None,
            "approval_id": str(approval_id) if approval_id else None,
        }
        self._audit(by, "finding.changed", finding.id, details)
        self._s.flush()
        return finding

    def _audit(self, by: uuid.UUID, action: str, finding_id: uuid.UUID, details: dict[str, Any]) -> None:
        audit.record(
            self._s,
            actor_type="user",
            actor_id=by,
            action=action,
            object_type="finding",
            object_id=str(finding_id),
            details=details,
        )

    # --- status and assessment ------------------------------------------------------------------------------------
    def transition(
        self,
        finding_id: uuid.UUID,
        to: str,
        *,
        reason: str,
        expected_revision: int,
        principal: Principal,
        resolution: str | None = None,
        duplicate_of_id: uuid.UUID | None = None,
        evidence_refs: list[dict[str, Any]] | None = None,
        ai_output_id: uuid.UUID | None = None,
    ) -> Finding:
        by = self.human(principal, Permission.FINDINGS_TRIAGE)
        if duplicate_of_id is not None:  # both rows, in one order: two simultaneous decisions cannot form a cycle
            for row_id in sorted((finding_id, duplicate_of_id)):
                self._repo.get_for_update(row_id)
        finding = self._open(finding_id, expected_revision)
        old = finding.status
        if to not in TRANSITIONS[old]:
            raise _conflict(f"{old} cannot become {to}; allowed: {', '.join(sorted(TRANSITIONS[old]))}")
        if (to == "rejected") != (resolution is not None):
            raise _invalid("a resolution is required for 'rejected' and only for it")
        if (to == "duplicate_candidate") != (duplicate_of_id is not None):
            raise _invalid("duplicate_of_id is required for 'duplicate_candidate' and only for it")
        if resolution == "confirmed_duplicate" and old != "duplicate_candidate":
            raise _invalid("only a duplicate_candidate can be rejected as a confirmed duplicate")
        approval_id = self._confirm(finding, to, reason, principal) if to in CONFIRMED else None
        if duplicate_of_id is not None:
            self._check_duplicate_target(finding, duplicate_of_id)
        if resolution != "confirmed_duplicate":  # a confirmed duplicate keeps its link to the original
            finding.duplicate_of_id = duplicate_of_id
        finding.status, finding.resolution = to, resolution
        detail = {
            "resolution": resolution,
            "duplicate_of_id": str(finding.duplicate_of_id) if finding.duplicate_of_id else None,
        }
        return self._changed(
            finding,
            by,
            [("status", old, to, {k: v for k, v in detail.items() if v})],
            reason,
            evidence_refs=evidence_refs or [],
            ai_output_id=ai_output_id,
            approval_id=approval_id,
        )

    def _confirm(self, finding: Finding, to: str, reason: str, principal: Principal) -> uuid.UUID | None:
        """Guards of validated_in_test and report_ready. High and critical need a lead, recorded as an approval."""
        if finding.validation_state != REPRODUCED:
            raise _conflict(f"{to} needs a local reproduction; validation state is {finding.validation_state}")
        if (newest := ValidationRepository(self._s).newest_result(finding.id)) not in (None, REPRODUCED):
            raise _conflict(f"the newest local test says {newest}; run it again or correct the test first")
        if finding.severity == "unrated":
            raise _conflict(f"{to} needs a severity rating")
        if to == "report_ready" and (count := len(_open_gaps(self._repo.annotations_of(finding.id)))):
            raise _conflict(f"{count} evidence gap(s) recorded by analysts are still open")
        if finding.severity not in _SERIOUS:
            return None
        by = self.human(principal, Permission.FINDINGS_CONFIRM)
        approval = Approval(
            subject_type="finding_confirmation",
            subject_id=finding.id,
            decision="approved",
            approver_id=by,
            reason=reason,
        )
        return self._repo.add(approval).id

    def _check_duplicate_target(self, finding: Finding, target_id: uuid.UUID) -> None:
        target = self._repo.get(target_id)
        if target is None:
            raise _invalid("the original finding does not exist")
        if target.id == finding.id:
            raise _invalid("a finding cannot be its own duplicate")
        if target.duplicate_of_id is not None:
            raise _conflict("the chosen original is itself marked as a duplicate; choose its original")
        if self._repo.duplicates_of(finding.id):
            raise _conflict("other findings are marked as duplicates of this one; move them first")

    def assess(
        self,
        finding_id: uuid.UUID,
        *,
        reason: str,
        expected_revision: int,
        principal: Principal,
        severity: tuple[Impact, Likelihood] | None = None,
        confidence: str | None = None,
        exploitability: str | None = None,
        evidence_refs: list[dict[str, Any]] | None = None,
        ai_output_id: uuid.UUID | None = None,
    ) -> Finding:
        """Set severity (from the rubric), confidence or exploitability. Each is its own field and history row."""
        by = self.human(principal, Permission.FINDINGS_TRIAGE)
        finding = self._open(finding_id, expected_revision)
        if finding.status in CONFIRMED:
            raise _conflict("return the finding to needs_review before changing a confirmed assessment")
        changes: list[tuple[str, str, str, dict[str, Any]]] = []
        if severity is not None:
            basis = {"impact": severity[0], "likelihood": severity[1], "rubric_revision": self._rules.revision}
            value = self._rules.severity(*severity)
            changes.append(("severity", finding.severity, value, basis))
            finding.severity, finding.severity_basis = value, basis
        if confidence is not None:
            changes.append(("confidence", finding.confidence, confidence, {}))
            finding.confidence, finding.confidence_by_analyst = confidence, True
        if exploitability is not None:
            if exploitability == "demonstrated_in_test" and finding.validation_state != REPRODUCED:
                raise _conflict("demonstrated_in_test needs a local reproduction")
            changes.append(("exploitability", finding.exploitability, exploitability, {}))
            finding.exploitability = exploitability
        if not changes:
            raise _invalid("nothing to change")
        return self._changed(finding, by, changes, reason, evidence_refs=evidence_refs or [], ai_output_id=ai_output_id)

    # --- analyst records ------------------------------------------------------------------------------------------
    def create_by_analyst(
        self,
        snapshot_id: uuid.UUID,
        *,
        title: str,
        category: str,
        path: str,
        line_start: int,
        line_end: int,
        statement: str,
        principal: Principal,
    ) -> Finding:
        """A finding no tool reported. Its place must exist in the stored source; the claim is kept as a note."""
        by = self.human(principal, Permission.FINDINGS_TRIAGE)
        snapshot = self._snapshot(snapshot_id)
        self._repo.lock_contract(snapshot.contract_id)
        files = self._files(snapshot_id, {path})
        index = SourceIndex(files[path], solidity=snapshot.language == "solidity") if path in files else None
        place = index.place(line_start, line_end) if index else None
        if place is None:
            raise _invalid("the cited lines do not exist in this snapshot")
        location = {"path": path, "line_start": line_start, "line_end": line_end}
        finding = self._build(
            snapshot, f"analyst:{category}", title, location, place, files, category=category, origin="analyst", by=by
        )
        if finding.dedup_key in {f.dedup_key for f in self._repo.of_snapshot(snapshot_id)}:
            raise _conflict("an analyst finding of this category already exists at this place")
        self._repo.add(finding)
        self._repo.add(FindingAnnotation(finding_id=finding.id, kind="ANALYST_NOTE", body=statement, created_by=by))
        self._audit(by, "finding.created", finding.id, {"snapshot_id": str(snapshot_id), "category": category})
        self.refresh(snapshot_id)
        return finding

    def annotate(
        self, finding_id: uuid.UUID, kind: str, body: str, refs: list[dict[str, Any]], *, principal: Principal
    ) -> FindingAnnotation:
        by = self.human(principal, Permission.FINDINGS_TRIAGE)
        self._valid_refs(self.get(finding_id), refs)
        row = self._repo.add(
            FindingAnnotation(finding_id=finding_id, kind=kind, body=body, evidence_refs=refs, created_by=by)
        )
        self._audit(by, "finding.annotated", finding_id, {"annotation_id": str(row.id), "kind": kind})
        return row

    def resolve_gap(self, annotation_id: uuid.UUID, note: str, *, principal: Principal) -> FindingAnnotation:
        by = self.human(principal, Permission.FINDINGS_TRIAGE)
        row = self._repo.annotation_for_update(annotation_id)
        if row is None or row.kind != "EVIDENCE_GAP":
            raise SentinelError(ErrorClass.NOT_FOUND, "evidence gap not found")
        if row.resolved_at is not None:
            raise _conflict("this gap is already resolved")
        row.resolved_by, row.resolved_at, row.resolution_note = by, datetime.now(UTC), note
        self._audit(by, "finding.gap_resolved", row.finding_id, {"annotation_id": str(row.id), "note": note})
        self._s.flush()
        return row

    def link(
        self,
        finding_id: uuid.UUID,
        other_id: uuid.UUID,
        kind: str,
        reason: str,
        *,
        principal: Principal,
        ai_output_id: uuid.UUID | None = None,
    ) -> FindingLink:
        by = self.human(principal, Permission.FINDINGS_TRIAGE)
        self.get(finding_id)
        self.get(other_id)
        if finding_id == other_id:
            raise _invalid("a finding cannot be linked to itself")
        self._accepted_proposal(ai_output_id, (finding_id, other_id))
        first, second = sorted((finding_id, other_id))
        if self._repo.link_exists(first, second, kind):
            raise _conflict("these findings are already linked")
        row = self._repo.add(
            FindingLink(
                finding_a_id=first,
                finding_b_id=second,
                kind=kind,
                reason=reason,
                created_by=by,
                ai_output_id=ai_output_id,
            )
        )
        self._audit(by, "finding.linked", finding_id, {"other": str(other_id), "kind": kind, "reason": reason})
        return row

    def add_known_issue(
        self,
        finding_id: uuid.UUID,
        *,
        title: str,
        source_name: str,
        source_url: str,
        published_on: date,
        match_basis: str,
        principal: Principal,
    ) -> KnownIssueMatch:
        """Record a public issue that may be the same problem. A candidate only: the finding is not changed."""
        by = self.human(principal, Permission.FINDINGS_TRIAGE)
        self.get(finding_id)
        parts = urlsplit(source_url)
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
            raise _invalid("source_url must be an https address without credentials")
        if published_on > datetime.now(UTC).date():
            raise _invalid("published_on is in the future")
        if source_url in {k.source_url for k in self._repo.known_issues_of(finding_id)}:
            raise _conflict("this source is already recorded for the finding")
        row = self._repo.add(
            KnownIssueMatch(
                finding_id=finding_id,
                title=title,
                source_name=source_name,
                source_url=source_url,
                published_on=published_on,
                match_basis=match_basis,
                review_status="candidate",
                created_by=by,
            )
        )
        self._audit(by, "finding.known_issue_added", finding_id, {"match_id": str(row.id), "source": source_name})
        return row

    def review_known_issue(
        self, match_id: uuid.UUID, decision: Literal["confirmed", "dismissed"], reason: str, *, principal: Principal
    ) -> KnownIssueMatch:
        by = self.human(principal, Permission.FINDINGS_TRIAGE)
        row = self._repo.known_issue_for_update(match_id)
        if row is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "known issue match not found")
        if row.review_status != "candidate":
            raise _conflict(f"already {row.review_status}")
        row.review_status, row.review_reason = decision, reason
        row.reviewed_by, row.reviewed_at = by, datetime.now(UTC)
        self._audit(by, f"finding.known_issue_{decision}", row.finding_id, {"match_id": str(row.id), "reason": reason})
        self._s.flush()
        return row


def _open_gaps(annotations: list[FindingAnnotation]) -> list[FindingAnnotation]:
    return [a for a in annotations if a.kind == "EVIDENCE_GAP" and a.resolved_at is None]
