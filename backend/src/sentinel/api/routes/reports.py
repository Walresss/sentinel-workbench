"""/api/v1 reports: drafts about findings, human review, local exports (ADR-042).

There is no endpoint that sends a report. ``submission-authorizations`` records a lead's permission for a person to
submit by hand, ``submissions`` what that person says they did."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, Field, field_serializer

from sentinel.api.deps import DbDep, StateDep, require
from sentinel.api.schemas import Page
from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal
from sentinel.findings.rules import load_finding_rules
from sentinel.reports.content import ReportContent
from sentinel.reports.document import STATUS_NOTES
from sentinel.reports.service import MEDIA_TYPES, ReportService
from sentinel.scope.programs import Line, Text

router = APIRouter(prefix="/api/v1", tags=["reports"])
ReaderDep = Annotated[Principal, Depends(require(Permission.READ))]
EditorDep = Annotated[Principal, Depends(require(Permission.REPORT_EDIT))]
ApproverDep = Annotated[Principal, Depends(require(Permission.REPORT_APPROVE))]


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class ReportIn(_In):
    program_id: uuid.UUID
    finding_id: uuid.UUID
    content: ReportContent


class _Revisioned(_In):
    expected_revision: int = Field(ge=1)


class RevisionIn(_Revisioned):
    content: ReportContent


class ReviewIn(_Revisioned):
    pass


class DecisionIn(_Revisioned):
    decision: Literal["approved", "rejected"]
    reason: Text


class ReasonIn(_Revisioned):
    reason: Text


class ExportIn(_In):
    format: Literal["markdown", "json"]


class SubmissionNoteIn(_In):
    external_reference: Line  # the number the programme gave the person


class ReportOut(_Out):
    id: uuid.UUID
    program_id: uuid.UUID
    finding_id: uuid.UUID
    status: str
    status_note: str = ""
    title: str = ""
    program_name: str = ""
    revision: int
    approval_id: uuid.UUID | None
    created_by: uuid.UUID
    created_at: datetime
    updated_at: datetime


class _Hashed(_Out):
    @field_serializer("document_sha256", "sha256", check_fields=False)
    def _hex(self, value: bytes) -> str:
        return value.hex()


class RevisionOut(_Hashed):
    revision: int
    finding_revision: int
    policy_id: uuid.UUID
    scope_decision_id: uuid.UUID
    validation_run_id: uuid.UUID | None
    validation_result: str | None
    problems: list[dict[str, Any]]  # what prevents a review
    ready: bool
    document_sha256: bytes
    created_by: uuid.UUID
    created_at: datetime


class ExportOut(_Hashed):
    id: uuid.UUID
    report_id: uuid.UUID
    revision: int
    report_status: str
    format: str
    sha256: bytes
    exported_by: uuid.UUID
    exported_at: datetime


class SubmissionOut(_Out):
    id: uuid.UUID
    report_id: uuid.UUID
    revision: int
    channel: str
    approval_id: uuid.UUID
    authorized_at: datetime
    expires_at: datetime
    sent_at: datetime | None  # by a person, outside Sentinel
    sent_by: uuid.UUID | None
    external_reference: str | None


class ReportDetailOut(BaseModel):
    report: ReportOut
    revisions: list[RevisionOut]
    exports: list[ExportOut]
    submissions: list[SubmissionOut]
    document: dict[str, Any]
    content: dict[str, Any]  # what the author wrote in the current revision


def _service(state: StateDep, session: DbDep) -> ReportService:
    rules = load_finding_rules(state.settings.finding_rules_path)
    return ReportService(session, state.artifacts, rules, state.settings.usage_mode)


ServiceDep = Annotated[ReportService, Depends(_service)]


def _out(report: Any, service: ReportService) -> ReportOut:
    return _outs([report], service)[0]


def _outs(reports: list[Any], service: ReportService) -> list[ReportOut]:
    labels = service.labels(reports)
    result = [ReportOut.model_validate(r) for r in reports]
    for out in result:
        out.status_note = STATUS_NOTES[out.status]
        out.title, out.program_name = labels[out.id]
    return result


@router.get("/reports")
def list_reports(
    _: ReaderDep,
    service: ServiceDep,
    finding_id: uuid.UUID | None = None,
    status: Literal["draft", "in_review", "approved", "withdrawn"] | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: uuid.UUID | None = None,
) -> Page[ReportOut]:
    page = service.page(finding_id=finding_id, status=status, limit=limit, cursor=cursor)
    return Page[ReportOut](items=_outs(page.items, service), next_cursor=page.next_cursor)


@router.post("/reports", status_code=201)
def create_report(body: ReportIn, principal: EditorDep, session: DbDep, service: ServiceDep) -> ReportDetailOut:
    """Needs current, approved programme rules that name the finding's contract. Unknown or stale scope: refused."""
    report = service.create(body.program_id, body.finding_id, body.content, principal=principal)
    session.commit()
    return _detail(service, report.id)


@router.get("/reports/{report_id}")
def get_report(report_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> ReportDetailOut:
    return _detail(service, report_id)


def _detail(service: ReportService, report_id: uuid.UUID) -> ReportDetailOut:
    detail = service.detail(report_id)
    return ReportDetailOut(
        report=_out(detail.report, service),
        revisions=[RevisionOut.model_validate(r) for r in detail.revisions],
        exports=[ExportOut.model_validate(e) for e in detail.exports],
        submissions=[SubmissionOut.model_validate(s) for s in detail.submissions],
        document=service.document(report_id, detail.report.revision),
        content=detail.revisions[-1].content,
    )


@router.post("/reports/{report_id}/revisions", status_code=201)
def revise_report(
    report_id: uuid.UUID, body: RevisionIn, principal: EditorDep, session: DbDep, service: ServiceDep
) -> ReportDetailOut:
    service.revise(report_id, body.expected_revision, body.content, principal=principal)
    session.commit()
    return _detail(service, report_id)


@router.post("/reports/{report_id}/review")
def request_review(
    report_id: uuid.UUID, body: ReviewIn, principal: EditorDep, session: DbDep, service: ServiceDep
) -> ReportOut:
    report = service.submit_for_review(report_id, body.expected_revision, principal=principal)
    session.commit()
    return _out(report, service)


@router.post("/reports/{report_id}/decision")
def decide_report(
    report_id: uuid.UUID, body: DecisionIn, principal: ApproverDep, session: DbDep, service: ServiceDep
) -> ReportOut:
    report = service.decide(report_id, body.expected_revision, body.decision, body.reason, principal=principal)
    session.commit()
    return _out(report, service)


@router.post("/reports/{report_id}/withdrawal")
def withdraw_report(
    report_id: uuid.UUID, body: ReasonIn, principal: EditorDep, session: DbDep, service: ServiceDep
) -> ReportOut:
    report = service.withdraw(report_id, body.expected_revision, body.reason, principal=principal)
    session.commit()
    return _out(report, service)


@router.post("/reports/{report_id}/exports", status_code=201)
def export_report(
    report_id: uuid.UUID, body: ExportIn, principal: EditorDep, session: DbDep, service: ServiceDep
) -> ExportOut:
    """Writes a file on this machine. The review status is printed in the file."""
    row = service.export(report_id, body.format, principal=principal)
    session.commit()
    return ExportOut.model_validate(row)


@router.get("/report-exports/{export_id}", response_class=Response)
def download_export(export_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> Response:
    row, data = service.exported(export_id)
    name = f"report-{row.report_id}-r{row.revision}-{row.report_status}.{'md' if row.format == 'markdown' else 'json'}"
    headers = {
        "Content-Disposition": f'attachment; filename="{name}"',
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
    }
    return Response(data, media_type=MEDIA_TYPES[row.format], headers=headers)


@router.post("/reports/{report_id}/submission-authorizations", status_code=201)
def authorize_submission(
    report_id: uuid.UUID, body: ReasonIn, principal: ApproverDep, session: DbDep, service: ServiceDep
) -> SubmissionOut:
    """Nothing is sent. A person may now submit this revision by hand through the named channel."""
    row = service.authorize(report_id, body.expected_revision, body.reason, principal=principal)
    session.commit()
    return SubmissionOut.model_validate(row)


@router.post("/report-submissions/{submission_id}/note")
def note_submission(
    submission_id: uuid.UUID, body: SubmissionNoteIn, principal: EditorDep, session: DbDep, service: ServiceDep
) -> SubmissionOut:
    row = service.note_submission(submission_id, body.external_reference, principal=principal)
    session.commit()
    return SubmissionOut.model_validate(row)
