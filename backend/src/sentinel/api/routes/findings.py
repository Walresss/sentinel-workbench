"""/api/v1 findings: review queue, provenance and evidence gaps, human decisions, labelled AI proposals."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from sentinel.ai.model import build_model_provider
from sentinel.ai.proposals import LABEL, RecordRef
from sentinel.ai.runner import ProposalService
from sentinel.api.contract_schemas import SnapshotOut
from sentinel.api.deps import DbDep, StateDep, require
from sentinel.api.routes.analysis import ToolRunOut, ToolWarningOut
from sentinel.api.schemas import JobOut, Page
from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal
from sentinel.core.evm import to_checksum
from sentinel.core.ids import uuid7
from sentinel.core.logging import correlation_id_var
from sentinel.findings.rules import Impact, Likelihood, load_finding_rules
from sentinel.findings.service import ASSESSMENT, TRANSITIONS, FindingService
from sentinel.jobs.ai import Task
from sentinel.jobs.service import JobService

router = APIRouter(prefix="/api/v1", tags=["findings"])
ReaderDep = Annotated[Principal, Depends(require(Permission.READ))]
TriageDep = Annotated[Principal, Depends(require(Permission.FINDINGS_TRIAGE))]
_NO_NUL = r"^[^\x00]*$"
Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=4000, pattern=_NO_NUL)]
Short = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300, pattern=_NO_NUL)]
Status = Literal[
    "new", "needs_review", "likely_false_positive", "needs_validation", "validated_in_test", "rejected",
    "duplicate_candidate", "report_ready",
]  # fmt: skip
Resolution = Literal[
    "false_positive", "not_a_security_issue", "intended_behaviour", "accepted_risk", "confirmed_duplicate"
]
Severity = Literal["critical", "high", "medium", "low", "informational", "unrated"]


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SourceRefIn(_In):
    type: Literal["source"]
    path: str = Field(min_length=1, max_length=500)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    quote: str | None = Field(default=None, max_length=600, pattern=_NO_NUL)


Refs = Annotated[list[SourceRefIn | RecordRef], Field(max_length=20)]


class TransitionIn(_In):
    to: Status
    reason: Reason
    expected_revision: int
    resolution: Resolution | None = None
    duplicate_of_id: uuid.UUID | None = None
    evidence_refs: Refs = []
    ai_output_id: uuid.UUID | None = None


class SeverityIn(_In):
    impact: Impact
    likelihood: Likelihood


class AssessmentIn(_In):
    reason: Reason
    expected_revision: int
    severity: SeverityIn | None = None
    confidence: Literal["high", "medium", "low", "unknown"] | None = None
    exploitability: Literal["not_assessed", "unlikely", "conditional", "plausible", "demonstrated_in_test"] | None = (
        None
    )
    evidence_refs: Refs = []
    ai_output_id: uuid.UUID | None = None


class FindingIn(_In):
    title: Short
    category: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{1,60}$")]
    path: str = Field(min_length=1, max_length=500)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    statement: Reason


class AnnotationIn(_In):
    kind: Literal["ANALYST_NOTE", "EVIDENCE_GAP"]
    body: Reason
    evidence_refs: Refs = []


class NoteIn(_In):
    note: Reason


class LinkIn(_In):
    other_id: uuid.UUID
    kind: Literal["same_root_cause", "related"]
    reason: Reason
    ai_output_id: uuid.UUID | None = None


class KnownIssueIn(_In):
    title: Short
    source_name: Short
    source_url: str = Field(max_length=2000, pattern=_NO_NUL)
    published_on: date
    match_basis: Reason


class KnownIssueReviewIn(_In):
    decision: Literal["confirmed", "dismissed"]
    reason: Reason


class AiReviewIn(_In):
    task: Task = "finding_review"
    sender_confirmed: bool = False


class SourceReviewIn(_In):
    sender_confirmed: bool = False


class ProposalDecisionIn(_In):
    decision: Literal["accepted", "rejected"]
    reason: Reason


class _Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class FindingOut(_Out):
    """``assessment`` is always present: being listed here does not make something a confirmed vulnerability."""

    id: uuid.UUID
    assessment: str = ASSESSMENT
    contract_id: uuid.UUID
    snapshot_id: uuid.UUID
    predecessor_id: uuid.UUID | None
    origin: str
    rule_id: str
    category: str
    taxonomy_refs: list[str]
    title: str
    path: str | None
    line_start: int | None
    line_end: int | None
    contract_name: str | None
    function_name: str | None
    excerpt: str
    status: str
    resolution: str | None
    severity: str
    severity_basis: dict[str, Any] | None
    confidence: str
    confidence_by_analyst: bool
    exploitability: str
    validation_state: str
    version_state: str | None
    next_version_state: str | None
    duplicate_of_id: uuid.UUID | None
    priority: int
    priority_band: str
    priority_reasons: list[dict[str, Any]]
    rules_revision: str
    revision: int
    first_detected_at: datetime
    updated_at: datetime


class FindingRowOut(BaseModel):
    finding: FindingOut
    chain_id: int
    address: str
    is_current_version: bool


class GapOut(_Out):
    code: str
    text: str
    annotation_id: uuid.UUID | None


class ChangeOut(_Out):
    id: uuid.UUID
    field: str
    from_value: str | None
    to_value: str | None
    reason: str
    detail: dict[str, Any]
    evidence_refs: list[dict[str, Any]]
    ai_output_id: uuid.UUID | None
    approval_id: uuid.UUID | None
    changed_by: uuid.UUID
    changed_at: datetime


class AnnotationOut(_Out):
    id: uuid.UUID
    finding_id: uuid.UUID
    kind: str
    body: str
    evidence_refs: list[dict[str, Any]]
    created_by: uuid.UUID
    created_at: datetime
    resolved_by: uuid.UUID | None
    resolved_at: datetime | None
    resolution_note: str | None


class LinkOut(_Out):
    id: uuid.UUID
    finding_a_id: uuid.UUID
    finding_b_id: uuid.UUID
    kind: str
    reason: str
    ai_output_id: uuid.UUID | None
    created_by: uuid.UUID
    created_at: datetime


class KnownIssueOut(_Out):
    id: uuid.UUID
    finding_id: uuid.UUID
    title: str
    source_name: str
    source_url: str
    published_on: date
    match_basis: str
    review_status: str
    review_reason: str | None
    reviewed_by: uuid.UUID | None
    reviewed_at: datetime | None
    created_by: uuid.UUID
    created_at: datetime


class SourceOut(BaseModel):
    warning: ToolWarningOut
    run: ToolRunOut


class RelatedOut(BaseModel):
    reason: str
    finding: FindingOut


class FindingDetailOut(BaseModel):
    finding: FindingOut
    chain_id: int
    address: str
    snapshot: SnapshotOut
    sources: list[SourceOut]
    evidence_gaps: list[GapOut]
    related: list[RelatedOut]
    duplicates: list[uuid.UUID]
    links: list[LinkOut]
    history: list[ChangeOut]
    annotations: list[AnnotationOut]
    known_issues: list[KnownIssueOut]
    allowed_transitions: list[str]


class GroupOut(BaseModel):
    key: dict[str, Any]
    findings: int
    contracts: int
    top_priority: int
    finding_ids: list[uuid.UUID]  # at most 100, in review order


class AiRunOut(_Out):
    id: uuid.UUID
    job_id: uuid.UUID
    task: str
    provider_id: str
    model_id: str | None
    prompt_version: str
    input_component_ids: list[str]
    flow_policy_decision: dict[str, Any]
    turns: int
    input_tokens: int
    output_tokens: int
    cost_usd: float
    status: str
    status_reason: str
    started_at: datetime
    finished_at: datetime | None


class AiOutputOut(_Out):
    id: uuid.UUID
    label: str = LABEL
    ai_run_id: uuid.UUID
    finding_id: uuid.UUID | None
    kind: str
    payload: dict[str, Any]
    verifier_status: str
    verifier_problems: list[str]
    review_status: str
    reviewed_by: uuid.UUID | None
    reviewed_at: datetime | None
    created_at: datetime


class AiAssistanceOut(BaseModel):
    runs: list[AiRunOut]
    proposals: list[AiOutputOut]


class AiStatusOut(BaseModel):
    provider_id: str
    model_id: str | None
    configured: bool
    reason: str
    run_limit_usd: float
    daily_limit_usd: float
    cost_today_usd: float


def _service(state: StateDep, session: DbDep) -> FindingService:
    return FindingService(session, state.artifacts, load_finding_rules(state.settings.finding_rules_path))


def _proposals(state: StateDep, session: DbDep) -> ProposalService:
    return ProposalService(session, state.artifacts, load_finding_rules(state.settings.finding_rules_path))


ServiceDep = Annotated[FindingService, Depends(_service)]
ProposalsDep = Annotated[ProposalService, Depends(_proposals)]


def _refs(refs: Any) -> list[dict[str, Any]]:
    return [r.model_dump(mode="json", exclude_none=True) for r in refs]


# --- reading ------------------------------------------------------------------------------------------------------


@router.get("/findings")
def list_findings(
    _: ReaderDep,
    service: ServiceDep,
    status: Status | None = None,
    severity: Severity | None = None,
    priority_band: Literal["high", "medium", "low"] | None = None,
    rule_id: Annotated[str | None, Query(max_length=200)] = None,
    contract_id: uuid.UUID | None = None,
    snapshot_id: uuid.UUID | None = None,
    chain_id: int | None = None,
    current_only: bool = True,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: Annotated[str | None, Query(max_length=60)] = None,
) -> Page[FindingRowOut]:
    """The review queue: highest priority first. ``current_only=false`` adds findings of replaced source versions."""
    filters = {
        "status": status,
        "severity": severity,
        "priority_band": priority_band,
        "rule_id": rule_id,
        "contract_id": contract_id,
        "snapshot_id": snapshot_id,
    }
    only = current_only and snapshot_id is None
    page = service.page(filters, chain_id=chain_id, current_only=only, limit=limit, cursor=cursor)
    items = [
        FindingRowOut(
            finding=FindingOut.model_validate(finding),
            chain_id=contract.chain_id,
            address=to_checksum(contract.address),
            is_current_version=contract.latest_snapshot_id == finding.snapshot_id,
        )
        for finding, contract in page.items
    ]
    return Page[FindingRowOut](items=items, next_cursor=page.next_cursor)


@router.get("/findings/groups")
def list_groups(
    _: ReaderDep,
    service: ServiceDep,
    by: Literal["rule", "function", "code"] = "rule",
    contract_id: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[GroupOut]:
    """Counts over current source versions. ``code``: the same rule on the same code, in any contract."""
    fixed = ("findings", "contracts", "top_priority", "finding_ids")
    out = []
    for row in service.groups(by, contract_id, limit):
        key = {k: v.hex() if isinstance(v, bytes) else v for k, v in row.items() if k not in fixed}
        out.append(GroupOut(key=key, **{k: row[k] for k in fixed}))
    return out


@router.get("/findings/rules")
def rules(_: ReaderDep, state: StateDep) -> dict[str, Any]:
    """The rule table in use: detector mapping, severity rubric, triage factors and the state machine."""
    table = load_finding_rules(state.settings.finding_rules_path)
    return {**table.model_dump(mode="json"), "transitions": {k: sorted(v) for k, v in TRANSITIONS.items()}}


@router.get("/findings/{finding_id}")
def get_finding(finding_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> FindingDetailOut:
    detail = service.detail(finding_id)
    return FindingDetailOut(
        finding=FindingOut.model_validate(detail.finding),
        chain_id=detail.contract.chain_id,
        address=to_checksum(detail.contract.address),
        snapshot=SnapshotOut.model_validate(detail.snapshot),
        sources=[
            SourceOut(
                warning=ToolWarningOut.model_validate(warning),
                run=ToolRunOut.model_validate(run).model_copy(
                    update={"has_raw_output": run.stdout_artifact_id is not None}
                ),
            )
            for warning, run in detail.sources
        ],
        evidence_gaps=[GapOut.model_validate(g) for g in detail.gaps],
        related=[RelatedOut(reason=reason, finding=FindingOut.model_validate(f)) for reason, f in detail.related],
        duplicates=[f.id for f in detail.duplicates],
        links=[LinkOut.model_validate(x) for x in detail.links],
        history=[ChangeOut.model_validate(c) for c in detail.changes],
        annotations=[AnnotationOut.model_validate(a) for a in detail.annotations],
        known_issues=[KnownIssueOut.model_validate(k) for k in detail.known_issues],
        allowed_transitions=sorted(TRANSITIONS[detail.finding.status]),
    )


# --- human decisions ----------------------------------------------------------------------------------------------


@router.post("/findings/{finding_id}/transitions")
def transition(
    finding_id: uuid.UUID, body: TransitionIn, principal: TriageDep, service: ServiceDep, session: DbDep
) -> FindingOut:
    row = service.transition(
        finding_id,
        body.to,
        reason=body.reason,
        expected_revision=body.expected_revision,
        principal=principal,
        resolution=body.resolution,
        duplicate_of_id=body.duplicate_of_id,
        evidence_refs=_refs(body.evidence_refs),
        ai_output_id=body.ai_output_id,
    )
    session.commit()
    return FindingOut.model_validate(row)


@router.post("/findings/{finding_id}/assessments")
def assess(
    finding_id: uuid.UUID, body: AssessmentIn, principal: TriageDep, service: ServiceDep, session: DbDep
) -> FindingOut:
    row = service.assess(
        finding_id,
        reason=body.reason,
        expected_revision=body.expected_revision,
        principal=principal,
        severity=(body.severity.impact, body.severity.likelihood) if body.severity else None,
        confidence=body.confidence,
        exploitability=body.exploitability,
        evidence_refs=_refs(body.evidence_refs),
        ai_output_id=body.ai_output_id,
    )
    session.commit()
    return FindingOut.model_validate(row)


@router.post("/snapshots/{snapshot_id}/findings", status_code=201)
def create_finding(
    snapshot_id: uuid.UUID, body: FindingIn, principal: TriageDep, service: ServiceDep, session: DbDep
) -> FindingOut:
    row = service.create_by_analyst(snapshot_id, **body.model_dump(), principal=principal)
    session.commit()
    return FindingOut.model_validate(row)


@router.post("/findings/{finding_id}/annotations", status_code=201)
def annotate(
    finding_id: uuid.UUID, body: AnnotationIn, principal: TriageDep, service: ServiceDep, session: DbDep
) -> AnnotationOut:
    row = service.annotate(finding_id, body.kind, body.body, _refs(body.evidence_refs), principal=principal)
    session.commit()
    return AnnotationOut.model_validate(row)


@router.post("/finding-annotations/{annotation_id}/resolve")
def resolve_gap(
    annotation_id: uuid.UUID, body: NoteIn, principal: TriageDep, service: ServiceDep, session: DbDep
) -> AnnotationOut:
    row = service.resolve_gap(annotation_id, body.note, principal=principal)
    session.commit()
    return AnnotationOut.model_validate(row)


@router.post("/findings/{finding_id}/links", status_code=201)
def link(finding_id: uuid.UUID, body: LinkIn, principal: TriageDep, service: ServiceDep, session: DbDep) -> LinkOut:
    row = service.link(
        finding_id, body.other_id, body.kind, body.reason, principal=principal, ai_output_id=body.ai_output_id
    )
    session.commit()
    return LinkOut.model_validate(row)


@router.post("/findings/{finding_id}/known-issues", status_code=201)
def add_known_issue(
    finding_id: uuid.UUID, body: KnownIssueIn, principal: TriageDep, service: ServiceDep, session: DbDep
) -> KnownIssueOut:
    row = service.add_known_issue(finding_id, **body.model_dump(), principal=principal)
    session.commit()
    return KnownIssueOut.model_validate(row)


@router.post("/known-issues/{match_id}/review")
def review_known_issue(
    match_id: uuid.UUID, body: KnownIssueReviewIn, principal: TriageDep, service: ServiceDep, session: DbDep
) -> KnownIssueOut:
    row = service.review_known_issue(match_id, body.decision, body.reason, principal=principal)
    session.commit()
    return KnownIssueOut.model_validate(row)


# --- AI assistance (optional, labelled, never a decision) ---------------------------------------------------------


@router.get("/ai/status")
def ai_status(_: ReaderDep, state: StateDep, session: DbDep, proposals: ProposalsDep) -> AiStatusOut:
    provider = build_model_provider(session, state.settings, state.secrets)
    configured, reason = provider.configured()
    return AiStatusOut(
        provider_id=provider.provider_id,
        model_id=provider.model_id,
        configured=configured,
        reason=reason,
        run_limit_usd=state.settings.ai_run_limit_usd,
        daily_limit_usd=state.settings.ai_daily_limit_usd,
        cost_today_usd=float(proposals.cost_today()),
    )


@router.post("/snapshots/{snapshot_id}/ai-review", status_code=201)
def request_source_review(
    snapshot_id: uuid.UUID,
    body: SourceReviewIn,
    principal: TriageDep,
    proposals: ProposalsDep,
    state: StateDep,
    session: DbDep,
) -> JobOut:
    """Claude reads the whole source version and files ideas for a manual review. Costs money (``/ai/status``)."""
    proposals.of_snapshot(snapshot_id)  # 404 for an unknown version
    jobs = JobService(session, queue_app=state.queue_app, sandbox=state.sandbox)
    result = jobs.submit(
        job_type="ai.source_review",
        idempotency_key=jobs.next_key("ai.source_review", "snapshot_id", str(snapshot_id)),
        payload={"snapshot_id": str(snapshot_id), "sender_confirmed": body.sender_confirmed},
        requested_by=principal.user_id,
        correlation_id=correlation_id_var.get(),
        usage_mode=state.settings.usage_mode,
    )
    session.commit()
    return JobOut.model_validate(result.job)


@router.get("/snapshots/{snapshot_id}/ai")
def source_reviews(snapshot_id: uuid.UUID, _: ReaderDep, proposals: ProposalsDep) -> AiAssistanceOut:
    runs, outputs = proposals.of_snapshot(snapshot_id)
    return AiAssistanceOut(
        runs=[AiRunOut.model_validate(r) for r in runs], proposals=[AiOutputOut.model_validate(o) for o in outputs]
    )


@router.post("/findings/{finding_id}/ai-review", status_code=201)
def request_ai_review(
    finding_id: uuid.UUID,
    body: AiReviewIn,
    principal: TriageDep,
    service: ServiceDep,
    state: StateDep,
    session: DbDep,
) -> JobOut:
    service.get(finding_id)
    result = JobService(session, queue_app=state.queue_app, sandbox=state.sandbox).submit(
        job_type="ai.research",
        idempotency_key=f"api:ai-research:{uuid7()}",
        payload={"finding_id": str(finding_id), "task": body.task, "sender_confirmed": body.sender_confirmed},
        requested_by=principal.user_id,
        correlation_id=correlation_id_var.get(),
        usage_mode=state.settings.usage_mode,
    )
    session.commit()
    return JobOut.model_validate(result.job)


@router.get("/findings/{finding_id}/ai")
def ai_assistance(finding_id: uuid.UUID, _: ReaderDep, proposals: ProposalsDep) -> AiAssistanceOut:
    runs, outputs = proposals.of_finding(finding_id)
    return AiAssistanceOut(
        runs=[AiRunOut.model_validate(r) for r in runs], proposals=[AiOutputOut.model_validate(o) for o in outputs]
    )


@router.get("/ai/runs/{run_id}/transcript", response_class=Response)
def ai_transcript(run_id: uuid.UUID, _: ReaderDep, proposals: ProposalsDep) -> Response:
    headers = {
        "Content-Disposition": f'attachment; filename="ai-run-{run_id}.json"',
        "Content-Security-Policy": "default-src 'none'; sandbox",
    }
    return Response(proposals.transcript(run_id), media_type="application/json", headers=headers)


@router.post("/ai/outputs/{output_id}/decision")
def decide_proposal(
    output_id: uuid.UUID, body: ProposalDecisionIn, principal: TriageDep, proposals: ProposalsDep, session: DbDep
) -> AiOutputOut:
    row = proposals.decide(output_id, body.decision, body.reason, principal=principal)
    session.commit()
    return AiOutputOut.model_validate(row)
