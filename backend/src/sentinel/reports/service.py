"""Report workflow (ADR-042): draft -> in_review -> approved, with exports at any time and submission by hand only.

There is no code here, and none anywhere else in Sentinel, that sends a report. ``authorize`` records that a lead
permits a person to submit the approved report; ``note_submission`` records what that person says they did.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from sqlalchemy.orm import Session

from sentinel.audit import service as audit
from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal, require_user
from sentinel.compliance.policy import PolicyEngine, UsageMode
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import (
    VALIDATION_CONCLUSIVE,
    Approval,
    Finding,
    ProgramPolicy,
    ReportDraft,
    ReportExport,
    ReportRevision,
    ReportSubmission,
    ScopeDecision,
    ValidationRun,
)
from sentinel.db.repositories import Page, ReportRepository, ScopeRepository, ValidationRepository
from sentinel.findings.rules import FindingRules
from sentinel.findings.service import REPRODUCED, FindingService
from sentinel.reports.content import ReportContent, open_points, wording_problems
from sentinel.reports.document import RENDERERS, build, to_bytes
from sentinel.scope.gate import IN, ScopeService

AUTHORIZATION_VALIDITY = timedelta(hours=24)
_MAX_DOCUMENT = 2 * 1024 * 1024
MEDIA_TYPES = {"markdown": "text/markdown; charset=utf-8", "json": "application/json"}
# Gaps of a finding that have to be closed before anybody reviews a report about it.
_BLOCKING_GAPS = {
    "NOT_REPRODUCED", "VALIDATION_DISAGREES", "SEVERITY_UNRATED", "SOURCE_SUPERSEDED", "LOCATION_UNKNOWN",
    "ANALYST_GAP",
}  # fmt: skip


@dataclass(frozen=True)
class ReportDetail:
    report: ReportDraft
    revisions: list[ReportRevision]
    exports: list[ReportExport]
    submissions: list[ReportSubmission]


class ReportService:
    def __init__(
        self, session: Session, artifacts: FilesystemArtifactStore, rules: FindingRules, usage_mode: UsageMode
    ) -> None:
        self._s = session
        self._artifacts = artifacts
        self._usage_mode = usage_mode
        self._repo = ReportRepository(session)
        self._scope = ScopeRepository(session)
        self._findings = FindingService(session, artifacts, rules)

    # --- read models ----------------------------------------------------------------------------------------------
    def page(
        self, *, finding_id: uuid.UUID | None, status: str | None, limit: int, cursor: uuid.UUID | None
    ) -> Page[ReportDraft]:
        return self._repo.reports_page(finding_id=finding_id, status=status, limit=limit, cursor=cursor)

    def labels(self, reports: list[ReportDraft]) -> dict[uuid.UUID, tuple[str, str]]:
        return self._repo.labels([r.id for r in reports])

    def detail(self, report_id: uuid.UUID) -> ReportDetail:
        return ReportDetail(
            self._report(report_id),
            self._repo.revisions(report_id),
            self._repo.exports(report_id),
            self._repo.submissions(report_id),
        )

    def document(self, report_id: uuid.UUID, revision: int | None = None) -> dict[str, Any]:
        row = self._repo.revision(report_id, revision or self._report(report_id).revision)
        if row is None:
            raise _missing("report revision")
        return dict(json.loads(self._artifacts.read(self._s, row.document_artifact_id)))

    # --- drafting -------------------------------------------------------------------------------------------------
    def create(
        self, program_id: uuid.UUID, finding_id: uuid.UUID, content: ReportContent, *, principal: Principal
    ) -> ReportDraft:
        by = require_user(self._s, principal, Permission.REPORT_EDIT)
        finding = self._findings.get(finding_id)
        if self._scope.program(program_id, lock=True) is None:
            raise _missing("programme")
        if (existing := self._repo.open_report(program_id, finding_id)) is not None:
            raise _conflict(f"report {existing.id} already covers this finding; revise it")
        scope, policy = self._in_scope(finding, program_id, by)
        report = self._repo.add(
            ReportDraft(program_id=program_id, finding_id=finding_id, status="draft", revision=1, created_by=by)
        )
        self._write(report, content, finding, policy, scope, by)
        self._audit(by, "report.created", report, {"finding_id": str(finding_id), "program_id": str(program_id)})
        return report

    def revise(
        self, report_id: uuid.UUID, expected_revision: int, content: ReportContent, *, principal: Principal
    ) -> ReportDraft:
        """A new revision from current evidence. It always goes back to draft: an approval covers one exact text."""
        by = require_user(self._s, principal, Permission.REPORT_EDIT)
        report = self._open(report_id, expected_revision, ("draft", "in_review", "approved"))
        if any(s.sent_at is not None for s in self._repo.submissions(report.id)):
            raise _conflict("this report was submitted; its text must stay as it was sent")
        finding = self._findings.get(report.finding_id)
        scope, policy = self._in_scope(finding, report.program_id, by)
        before = report.status
        self._move(report, "draft", revision=report.revision + 1)
        self._write(report, content, finding, policy, scope, by)
        self._audit(by, "report.revised", report, {"from_status": before})
        return report

    def _in_scope(self, finding: Finding, program_id: uuid.UUID, by: uuid.UUID) -> tuple[ScopeDecision, ProgramPolicy]:
        """The programme's current, approved rules must name this exact contract. Asked again at every step."""
        decision = ScopeService(self._s).check(finding.contract_id, "report", program_id)
        if decision.membership != IN:
            audit.record_durable(
                self._s,
                actor_type="user",
                actor_id=by,
                action="report.scope_blocked",
                object_type="finding",
                object_id=str(finding.id),
                details={"program_id": str(program_id), "result": decision.result, "membership": decision.membership},
            )
            raise SentinelError(ErrorClass.SCOPE_BLOCKED, f"{decision.membership}: {decision.reason}")
        return decision, self._policy(decision.policy_ids[0])  # one programme was asked: one version answers

    def _write(
        self,
        report: ReportDraft,
        content: ReportContent,
        finding: Finding,
        policy: ProgramPolicy,
        scope: ScopeDecision,
        by: uuid.UUID,
    ) -> None:
        detail = self._findings.detail(finding.id)
        levels = [str(rule["level"]) for rule in policy.severity_rules]
        wrong = wording_problems(content, reproduced=finding.validation_state == REPRODUCED)
        wrong += self._reference_problems(finding, content)
        if content.program_severity is not None and content.program_severity not in levels:
            wrong.append(f"the programme's rules have no level {content.program_severity!r}")
        if wrong:
            raise SentinelError(ErrorClass.INVALID_INPUT, "; ".join(wrong[:5]))
        problems = [{"code": g.code, "text": g.text} for g in detail.gaps if g.code in _BLOCKING_GAPS]
        if finding.status != "report_ready":
            problems.append({"code": "FINDING_NOT_REPORT_READY", "text": f"The status is {finding.status}."})
        problems += open_points(content, levels)
        run = self._run_of(finding)
        place = (detail.contract.chain_id, detail.contract.address)
        asset = next(a for a in self._scope.assets([policy.id]) if a.in_scope and (a.chain_id, a.address) == place)
        program = self._scope.program(report.program_id)
        assert program is not None  # foreign key
        lineage = self._findings.lineage(detail.snapshot)
        data = to_bytes(build(report, content, detail, program, policy, asset, scope, run, lineage))
        stored = self._artifacts.put(self._s, data, MEDIA_TYPES["json"], max_bytes=_MAX_DOCUMENT)
        usable = run if run is not None and run.result in VALIDATION_CONCLUSIVE else None
        self._repo.add(
            ReportRevision(
                report_id=report.id,
                revision=report.revision,
                finding_id=finding.id,
                finding_revision=finding.revision,
                policy_id=policy.id,
                scope_decision_id=scope.id,
                scope_membership=scope.membership,
                validation_run_id=usable.id if usable else None,
                validation_result=usable.result if usable else None,
                content=content.model_dump(mode="json"),
                problems=problems,
                ready=not problems,
                document_artifact_id=stored.id,
                document_sha256=hashlib.sha256(data).digest(),
                created_by=by,
            )
        )

    def _run_of(self, finding: Finding) -> ValidationRun | None:
        """The run behind the finding's validation state; otherwise the newest request, which was blocked or failed."""
        runs = ValidationRepository(self._s)
        if finding.validation_run_id is not None:
            found = runs.run(finding.validation_run_id)
            return found[0] if found else None
        newest = runs.runs_page(finding_id=finding.id, fixture_id=None, limit=200, cursor=None).items
        return next((run for run, _ in newest if run.validated_finding_id == finding.id), None)

    def _reference_problems(self, finding: Finding, content: ReportContent) -> list[str]:
        refs = content.references()
        problems = self._findings.check_refs(
            finding.snapshot_id, finding.id, [r for r in refs if r["type"] != "validation_run"]
        )
        for ref in (r for r in refs if r["type"] == "validation_run"):
            found = ValidationRepository(self._s).run(uuid.UUID(ref["id"]))
            run = found[0] if found else None
            if run is None or run.validated_finding_id != finding.id or run.result not in VALIDATION_CONCLUSIVE:
                problems.append(f"validation_run {ref['id']} is not a finished test of this finding")
        return problems

    # --- review ---------------------------------------------------------------------------------------------------
    def submit_for_review(self, report_id: uuid.UUID, expected_revision: int, *, principal: Principal) -> ReportDraft:
        by = require_user(self._s, principal, Permission.REPORT_EDIT)
        report = self._open(report_id, expected_revision, ("draft",))
        self._still_true(report, by)
        self._move(report, "in_review")
        self._audit(by, "report.review_requested", report, {})
        return report

    def decide(
        self,
        report_id: uuid.UUID,
        expected_revision: int,
        decision: Literal["approved", "rejected"],
        reason: str,
        *,
        principal: Principal,
    ) -> ReportDraft:
        """A lead who wrote nothing of this report decides. Rejected means: back to draft."""
        by = require_user(self._s, principal, Permission.REPORT_APPROVE)
        report = self._open(report_id, expected_revision, ("in_review",))
        self._not_an_author(report, by)
        if decision == "approved":
            self._still_true(report, by)
        approval = self._repo.add(
            Approval(subject_type="report", subject_id=report.id, decision=decision, approver_id=by, reason=reason)
        )
        if decision == "approved":
            self._move(report, "approved", approval_id=approval.id)
        else:
            self._move(report, "draft")
        self._audit(by, f"report.{decision}", report, {"approval_id": str(approval.id)})
        return report

    def withdraw(
        self, report_id: uuid.UUID, expected_revision: int, reason: str, *, principal: Principal
    ) -> ReportDraft:
        by = require_user(self._s, principal, Permission.REPORT_EDIT)
        report = self._open(report_id, expected_revision, ("draft", "in_review", "approved"))
        self._move(report, "withdrawn")
        self._audit(by, "report.withdrawn", report, {"reason": reason})
        return report

    def _still_true(self, report: ReportDraft, by: uuid.UUID) -> ReportRevision:
        """The text was complete when written, and neither finding, tests nor programme rules changed since."""
        row = self._repo.revision(report.id, report.revision)
        assert row is not None  # written together with the report
        if not row.ready:
            raise _conflict(f"the report is not complete: {', '.join(str(p['code']) for p in row.problems)}")
        finding = self._findings.get(report.finding_id)
        _, policy = self._in_scope(finding, report.program_id, by)
        gaps = {g.code for g in self._findings.detail(finding.id).gaps} & _BLOCKING_GAPS
        if finding.revision != row.finding_revision or policy.id != row.policy_id or gaps:
            raise _conflict("the finding or the programme rules changed since this revision; revise the report")
        return row

    def _not_an_author(self, report: ReportDraft, by: uuid.UUID) -> None:
        if by in {r.created_by for r in self._repo.revisions(report.id)}:
            raise SentinelError(ErrorClass.PERMISSION_DENIED, "separation of duties: an author cannot decide")

    # --- export ---------------------------------------------------------------------------------------------------
    def export(self, report_id: uuid.UUID, fmt: Literal["markdown", "json"], *, principal: Principal) -> ReportExport:
        """A file for a person on this machine. The same revision in the same status always gives the same bytes."""
        by = require_user(self._s, principal, Permission.REPORT_EDIT)
        report = self._report(report_id, lock=True)
        document = self.document(report.id, report.revision)
        policy = PolicyEngine(self._s)
        for component in document["data_components"]:
            policy.require(component, self._usage_mode, "export", actor_type="user", actor_id=by)
        data = RENDERERS[fmt](document, report.status)
        stored = self._artifacts.put(self._s, data, MEDIA_TYPES[fmt], max_bytes=_MAX_DOCUMENT)
        row = self._repo.add(
            ReportExport(
                report_id=report.id,
                revision=report.revision,
                report_status=report.status,
                format=fmt,
                artifact_id=stored.id,
                sha256=hashlib.sha256(data).digest(),
                exported_by=by,
            )
        )
        self._audit(by, "report.exported", report, {"format": fmt, "sha256": row.sha256.hex(), "status": report.status})
        return row

    def exported(self, export_id: uuid.UUID) -> tuple[ReportExport, bytes]:
        row = self._repo.export(export_id)
        if row is None:
            raise _missing("export")
        return row, self._artifacts.read(self._s, row.artifact_id)

    # --- submission by a person -----------------------------------------------------------------------------------
    def authorize(
        self, report_id: uuid.UUID, expected_revision: int, reason: str, *, principal: Principal
    ) -> ReportSubmission:
        """Permit a person to hand in this exact revision through the official channel, within a day."""
        by = require_user(self._s, principal, Permission.REPORT_APPROVE)
        report = self._open(report_id, expected_revision, ("approved",))
        self._not_an_author(report, by)
        row = self._still_true(report, by)
        now = datetime.now(UTC)
        until = now + AUTHORIZATION_VALIDITY
        approval = self._repo.add(
            Approval(
                subject_type="report_submission",
                subject_id=report.id,
                decision="approved",
                approver_id=by,
                reason=reason,
                valid_until=until,
            )
        )
        permission = self._repo.add(
            ReportSubmission(
                report_id=report.id,
                revision=report.revision,
                channel=self._policy(row.policy_id).disclosure_channel,
                approval_id=approval.id,
                authorized_at=now,
                expires_at=until,
            )
        )
        self._audit(by, "report.submission_authorized", report, {"submission_id": str(permission.id)})
        return permission

    def note_submission(
        self, submission_id: uuid.UUID, external_reference: str, *, principal: Principal
    ) -> ReportSubmission:
        """What a person says they did outside Sentinel. Nothing is sent by recording it."""
        by = require_user(self._s, principal, Permission.REPORT_EDIT)
        row = self._repo.submission(submission_id)
        if row is None:
            raise _missing("submission permission")
        report = self._open(row.report_id, row.revision, ("approved",))
        if any(s.sent_at is not None for s in self._repo.submissions(report.id)):
            raise _conflict("a submission of this report is already recorded")
        now = datetime.now(UTC)
        if now >= row.expires_at:
            raise _conflict("this permission has expired; a lead must decide again")
        row.sent_at, row.sent_by, row.external_reference = now, by, external_reference
        self._s.flush()
        self._audit(by, "report.submission_noted", report, {"submission_id": str(row.id)})
        return row

    # --- helpers --------------------------------------------------------------------------------------------------
    def _report(self, report_id: uuid.UUID, *, lock: bool = False) -> ReportDraft:
        report = self._repo.report(report_id, lock=lock)
        if report is None:
            raise _missing("report")
        return report

    def _policy(self, policy_id: uuid.UUID) -> ProgramPolicy:
        policy = self._scope.policy(policy_id)
        assert policy is not None  # versions are never deleted
        return policy

    def _open(self, report_id: uuid.UUID, expected_revision: int, statuses: tuple[str, ...]) -> ReportDraft:
        report = self._report(report_id, lock=True)
        if report.revision != expected_revision:
            raise _conflict(f"the report is now at revision {report.revision}; reload it")
        if report.status not in statuses:
            raise _conflict(f"not possible while the report is {report.status}")
        return report

    def _move(
        self, report: ReportDraft, status: str, *, approval_id: uuid.UUID | None = None, revision: int | None = None
    ) -> None:
        report.status, report.approval_id, report.updated_at = status, approval_id, datetime.now(UTC)
        report.revision = revision or report.revision
        self._s.flush()

    def _audit(self, by: uuid.UUID, action: str, report: ReportDraft, details: dict[str, Any]) -> None:
        audit.record(
            self._s,
            actor_type="user",
            actor_id=by,
            action=action,
            object_type="report",
            object_id=str(report.id),
            details={"revision": report.revision, **details},
        )


def _missing(what: str) -> SentinelError:
    return SentinelError(ErrorClass.NOT_FOUND, f"{what} not found")


def _conflict(message: str) -> SentinelError:
    return SentinelError(ErrorClass.CONFLICT, message)
