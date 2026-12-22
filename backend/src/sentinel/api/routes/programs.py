"""/api/v1 programmes: disclosure programmes, versions of their rules, re-checks and the scope of a contract (ADR-042).

Nothing here opens a programme page. A person reads the official source and records it; a second one approves."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Response
from pydantic import AwareDatetime, BaseModel, ConfigDict, field_serializer

from sentinel.api.deps import DbDep, StateDep, require
from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal
from sentinel.core.evm import to_checksum
from sentinel.scope.catalog import catalog_entries, import_from_catalog
from sentinel.scope.gate import ScopeService
from sentinel.scope.programs import PolicyDetail, PolicyIn, ProgramDetail, ProgramIn, ProgramService, Text

router = APIRouter(prefix="/api/v1", tags=["programs"])
ReaderDep = Annotated[Principal, Depends(require(Permission.READ))]
RecorderDep = Annotated[Principal, Depends(require(Permission.SCOPE_RECORD))]
ApproverDep = Annotated[Principal, Depends(require(Permission.SCOPE_APPROVE))]


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class DecisionIn(_In):
    decision: Literal["approved", "rejected"]
    reason: Text


class WithdrawIn(_In):
    reason: Text


class CheckIn(_In):
    outcome: Literal["unchanged", "changed", "unreachable"]
    checked_at: AwareDatetime
    note: Text


class AssetOut(_Out):
    asset_type: str
    in_scope: bool
    label: str
    chain_id: int | None
    address: bytes | None
    identifier: str | None
    source_note: str

    @field_serializer("address")
    def _checksum(self, value: bytes | None) -> str | None:
        return to_checksum(value) if value is not None else None


class CheckOut(_Out):
    id: uuid.UUID
    outcome: str
    checked_at: datetime
    note: str
    checked_by: uuid.UUID


class PolicyOut(_Out):
    id: uuid.UUID
    program_id: uuid.UUID
    version: int
    source_url: str
    source_version: str | None
    checked_at: datetime
    valid_until: datetime
    program_status: str
    summary: str
    accepted_classes: list[str]
    excluded_classes: list[str]
    local_testing: str
    fork_testing: str
    testnet_testing: str
    mainnet_testing: str
    testing_notes: str
    severity_rules: list[dict[str, Any]]
    severity_notes: str
    disclosure_channel: str
    disclosure_rules: str
    notes: str
    origin: str
    content_sha256: bytes
    status: str
    approval_id: uuid.UUID | None
    created_by: uuid.UUID
    created_at: datetime
    withdrawn_by: uuid.UUID | None
    withdrawn_reason: str | None

    @field_serializer("content_sha256")
    def _hex(self, value: bytes) -> str:
        return value.hex()


class PolicyDetailOut(BaseModel):
    policy: PolicyOut
    assets: list[AssetOut]
    checks: list[CheckOut]
    changes: list[str]  # compared with the version before
    last_checked_at: datetime  # when a person last found the official page unchanged
    check_due_at: datetime  # after this moment the version permits nothing
    stale_reason: str | None


class ProgramOut(_Out):
    id: uuid.UUID
    slug: str
    name: str
    operator: str
    platform: str
    created_by: uuid.UUID
    created_at: datetime


class ProgramRowOut(ProgramOut):
    attention: list[str]  # NO_RULES, PENDING_REVIEW, STALE, NOT_ACTIVE or CURRENT
    version: int | None  # the newest version that was not rejected or withdrawn
    version_status: str | None
    program_status: str | None
    source_url: str | None
    last_checked_at: datetime | None
    check_due_at: datetime | None
    stale_reason: str | None
    eligible_assets: int
    excluded_assets: int


class CatalogEntryOut(BaseModel):
    """A file in ``config/programs``. It is a draft for people and permits nothing, stored or not."""

    slug: str
    name: str
    operator: str
    source_url: str
    checked_at: datetime
    importable_until: datetime
    importable: bool
    eligible_assets: int
    excluded_assets: int
    program_id: uuid.UUID | None  # already in the database
    stored_version: int | None  # the version with exactly this content
    stored_status: str | None


class ProgramDetailOut(BaseModel):
    program: ProgramOut
    policies: list[PolicyDetailOut]  # newest first


class NamedIn(BaseModel):
    policy_id: uuid.UUID
    program_id: uuid.UUID
    version: int
    status: str
    program_status: str
    source_url: str
    local_testing: str
    listed_as: list[str]  # eligible, excluded; empty: this version does not name the contract
    last_checked_at: datetime
    valid_until: datetime


class ScopeOut(BaseModel):
    result: str  # may a local test run?
    membership: str  # in_scope, out_of_scope or unknown
    reason: str
    local_testing_allowed: bool
    evidence: list[NamedIn]


def _service(session: DbDep) -> ProgramService:
    return ProgramService(session)


ServiceDep = Annotated[ProgramService, Depends(_service)]


def _policy_out(detail: PolicyDetail) -> PolicyDetailOut:
    return PolicyDetailOut(
        policy=PolicyOut.model_validate(detail.policy),
        assets=[AssetOut.model_validate(a) for a in detail.assets],
        checks=[CheckOut.model_validate(c) for c in detail.checks],
        changes=detail.changes,
        last_checked_at=detail.last_checked,
        check_due_at=detail.check_due,
        stale_reason=detail.stale(),
    )


def _row_out(detail: ProgramDetail) -> ProgramRowOut:
    state = detail.state()
    current = state.current
    return ProgramRowOut(
        **ProgramOut.model_validate(detail.program).model_dump(),
        attention=list(state.attention),
        version=current.policy.version if current else None,
        version_status=current.policy.status if current else None,
        program_status=current.policy.program_status if current else None,
        source_url=current.policy.source_url if current else None,
        last_checked_at=current.last_checked if current else None,
        check_due_at=current.check_due if current else None,
        stale_reason=current.stale() if current else None,
        eligible_assets=sum(a.in_scope for a in current.assets) if current else 0,
        excluded_assets=sum(not a.in_scope for a in current.assets) if current else 0,
    )


def _program_out(detail: ProgramDetail) -> ProgramDetailOut:
    return ProgramDetailOut(
        program=ProgramOut.model_validate(detail.program), policies=[_policy_out(p) for p in detail.policies]
    )


@router.get("/programs")
def list_programs(_: ReaderDep, service: ServiceDep) -> list[ProgramRowOut]:
    return [_row_out(p) for p in service.programs()]


@router.get("/program-catalog")
def list_catalog(_: ReaderDep, state: StateDep, session: DbDep) -> list[CatalogEntryOut]:
    return [CatalogEntryOut(**vars(e)) for e in catalog_entries(session, state.settings.programs_dir)]


@router.post("/program-catalog/{slug}/imports", status_code=201)
def import_catalog_entry(
    slug: str, principal: RecorderDep, state: StateDep, session: DbDep, service: ServiceDep, response: Response
) -> ProgramDetailOut:
    """Store the file as a pending version. Whoever imports it cannot approve it."""
    result = import_from_catalog(session, state.settings.programs_dir, slug, principal=principal)
    session.commit()
    response.status_code = 201 if result.created else 200
    return _program_out(service.get(result.policy.program_id))


@router.post("/programs", status_code=201)
def create_program(body: ProgramIn, principal: RecorderDep, session: DbDep, service: ServiceDep) -> ProgramOut:
    program = service.create(body, principal=principal)
    session.commit()
    return ProgramOut.model_validate(program)


@router.get("/programs/{program_id}")
def get_program(program_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> ProgramDetailOut:
    """Every version of the rules, newest first, with assets, re-checks and what changed."""
    return _program_out(service.get(program_id))


@router.post("/programs/{program_id}/policies", status_code=201)
def add_policy(
    program_id: uuid.UUID, body: PolicyIn, principal: RecorderDep, session: DbDep, service: ServiceDep
) -> PolicyDetailOut:
    """Record what the official source says now. Pending: it permits nothing, but its exclusions count at once."""
    service.add_policy(program_id, body, principal=principal)
    session.commit()
    return _policy_out(service.get(program_id).policies[0])


@router.post("/program-policies/{policy_id}/decision")
def decide_policy(
    policy_id: uuid.UUID, body: DecisionIn, principal: ApproverDep, session: DbDep, service: ServiceDep
) -> PolicyOut:
    policy = service.decide_policy(policy_id, body.decision, body.reason, principal=principal)
    session.commit()
    return PolicyOut.model_validate(policy)


@router.post("/program-policies/{policy_id}/withdrawal")
def withdraw_policy(
    policy_id: uuid.UUID, body: WithdrawIn, principal: RecorderDep, session: DbDep, service: ServiceDep
) -> PolicyOut:
    policy = service.withdraw(policy_id, body.reason, principal=principal)
    session.commit()
    return PolicyOut.model_validate(policy)


@router.post("/program-policies/{policy_id}/checks", status_code=201)
def add_check(
    policy_id: uuid.UUID, body: CheckIn, principal: RecorderDep, session: DbDep, service: ServiceDep
) -> CheckOut:
    """The official source was opened again and compared with this version."""
    row = service.add_check(policy_id, body.outcome, body.checked_at, body.note, principal=principal)
    session.commit()
    return CheckOut.model_validate(row)


@router.get("/contracts/{contract_id}/scope")
def get_scope(contract_id: uuid.UUID, _: ReaderDep, session: DbDep, program_id: uuid.UUID | None = None) -> ScopeOut:
    """What the gate would answer now, and why. Reading it authorizes nothing; every run and report asks again."""
    service = ScopeService(session)
    answer = service.preview(contract_id, program_id)
    return ScopeOut(
        result=answer.result,
        membership=answer.membership,
        reason=answer.reason,
        local_testing_allowed=answer.allowed,
        evidence=[
            NamedIn(
                policy_id=view.policy.id,
                program_id=view.policy.program_id,
                version=view.policy.version,
                status=view.policy.status,
                program_status=view.policy.program_status,
                source_url=view.policy.source_url,
                local_testing=view.policy.local_testing,
                listed_as=sorted("eligible" if eligible else "excluded" for eligible in view.named),
                last_checked_at=view.last_checked,
                valid_until=view.policy.valid_until,
            )
            for view in service.views(contract_id, program_id)
        ],
    )
