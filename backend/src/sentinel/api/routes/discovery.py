"""/api/v1/discovery and /api/v1/protocols: candidates with provenance, evidence, review, operator input (D7)
and an honest summary of what discovery can do (HTTP mapping only)."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query

from sentinel.api.deps import DbDep, StateDep, require
from sentinel.api.discovery_schemas import (
    CandidateDetailOut,
    CandidateOut,
    CandidateReview,
    DiscoverySummaryOut,
    ObservationOut,
    ProtocolDetailOut,
    ProtocolIn,
    ProtocolOut,
    SmallProjectContractOut,
    SmallProjectOut,
    SmallProjectsOut,
    SourceChannelOut,
    TargetIn,
    candidate_out,
)
from sentinel.api.schemas import JobOut, Page
from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal
from sentinel.chains.service import ChainService
from sentinel.compliance.policy import PolicyEngine
from sentinel.contracts.service import THIRD_PARTY_SOURCE, ContractService
from sentinel.core.evm import to_checksum
from sentinel.core.ids import uuid7
from sentinel.core.logging import correlation_id_var
from sentinel.discovery.confidence import load_rules
from sentinel.discovery.service import DiscoveryService
from sentinel.discovery.small_projects import ALL_ATTRIBUTION, CHAIN_PREFIX
from sentinel.jobs.service import JobService
from sentinel.jobs.small_projects import JOB_NAME, SmallProjectsInput

router = APIRouter(prefix="/api/v1", tags=["discovery"])
ReaderDep = Annotated[Principal, Depends(require(Permission.READ))]
SubmitterDep = Annotated[Principal, Depends(require(Permission.DISCOVERY_SUBMIT))]
ReviewerDep = Annotated[Principal, Depends(require(Permission.DISCOVERY_REVIEW))]
Confidence = Annotated[str | None, Query(pattern=r"^(HIGH|MEDIUM|LOW|CONFLICT)$")]


def _service(state: StateDep, session: DbDep) -> DiscoveryService:
    return DiscoveryService(session, load_rules(state.settings.confidence_rules_path))


ServiceDep = Annotated[DiscoveryService, Depends(_service)]


@router.get("/discovery/summary")
def discovery_summary(_: ReaderDep, state: StateDep, session: DbDep, service: ServiceDep) -> DiscoverySummaryOut:
    chains = ChainService(session)
    views = [chains.describe(c, state.secrets, state.settings.usage_mode) for c in chains.search(enabled=True)]
    live = any(v.data_availability == "READY" for v in views)
    return DiscoverySummaryOut(
        counts=service.summary(),
        chains=[
            {
                "chain_id": v.chain.id,
                "name": v.chain.name,
                "discovery_status": v.discovery_status,
                "data_availability": v.data_availability,
                "onchain_access": v.onchain_access,
            }
            for v in views
        ],
        live_onchain_discovery=live,
        note=(
            "on-chain discovery (registries, factories, deployments, code checks) is available for chains whose "
            "data_availability is READY"
            if live
            else "no authorized RPC provider is configured: only seed-based and operator-supplied discovery runs; "
            "no on-chain data has been read"
        ),
    )


@router.get("/discovery/candidates")
def list_candidates(
    _: ReaderDep,
    service: ServiceDep,
    chain_id: Annotated[int | None, Query(gt=0)] = None,
    protocol_id: uuid.UUID | None = None,
    eligibility: Annotated[str | None, Query(max_length=40)] = None,
    confidence: Confidence = None,
    evidence_type: Annotated[str | None, Query(max_length=40)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: uuid.UUID | None = None,
) -> Page[CandidateOut]:
    page = service.candidates(
        chain_id=chain_id,
        protocol_id=protocol_id,
        eligibility=eligibility,
        confidence=confidence,
        evidence_type=evidence_type,
        limit=limit,
        cursor=cursor,
    )
    methods = service.first_methods(page.items)
    return Page[CandidateOut](
        items=[
            candidate_out(r, method=methods.get((r.association.protocol_id, r.association.contract_id)))
            for r in page.items
        ],
        next_cursor=page.next_cursor,
    )


@router.get("/discovery/candidates/{candidate_id}")
def get_candidate(candidate_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> CandidateDetailOut:
    row, observations, retracted = service.candidate(candidate_id)
    first = next((o.method for o in observations if o.method != "reorg_retraction"), None)
    return CandidateDetailOut(
        candidate=candidate_out(row, method=first),
        provenance=[
            ObservationOut.model_validate(o).model_copy(update={"retracted": o.id in retracted}) for o in observations
        ],
    )


@router.post("/discovery/candidates/{candidate_id}/review")
def review_candidate(
    candidate_id: uuid.UUID, body: CandidateReview, principal: ReviewerDep, service: ServiceDep, session: DbDep
) -> CandidateOut:
    row = service.review_candidate(candidate_id, decision=body.decision, reason=body.reason, by=principal.user_id)
    session.commit()
    return candidate_out(row)


@router.get("/discovery/observations")
def list_observations(
    _: ReaderDep,
    service: ServiceDep,
    method: Annotated[str | None, Query(max_length=40)] = None,
    chain_id: Annotated[int | None, Query(gt=0)] = None,
    contract_id: uuid.UUID | None = None,
    protocol_id: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: uuid.UUID | None = None,
) -> Page[ObservationOut]:
    page = service.observations(method=method, chain_id=chain_id, contract_id=contract_id, protocol_id=protocol_id,
                                limit=limit, cursor=cursor)  # fmt: skip
    return Page[ObservationOut](
        items=[ObservationOut.model_validate(o) for o in page.items], next_cursor=page.next_cursor
    )


@router.post("/discovery/targets", status_code=201)
def submit_target(
    body: TargetIn, principal: SubmitterDep, state: StateDep, service: ServiceDep, session: DbDep
) -> CandidateOut:
    result = service.operator_target(
        chain_id=body.chain_id, address=body.address, protocol_slug=body.protocol_slug,
        protocol_name=body.protocol_name, role=body.role, evidence_url=body.evidence_url, note=body.note,
        usage_mode=state.settings.usage_mode, by=principal.user_id,
    )  # fmt: skip
    session.commit()
    row, _, _ = service.candidate(result.association_id)
    return candidate_out(row, method="operator_target")


@router.get("/discovery/small-projects")
def list_small_projects(
    _: ReaderDep,
    state: StateDep,
    session: DbDep,
    service: ServiceDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
) -> SmallProjectsOut:
    contracts = ContractService(session, state.artifacts)
    source: list[SourceChannelOut] = []
    for chain in ChainService(session).search(enabled=True, testnet=False):
        if chain.id not in CHAIN_PREFIX:
            continue
        permitted, blocked = contracts.source_channels(chain.id, state.secrets, state.settings.usage_mode)
        # Only what the operator can settle here; both steps at once, not the second one after the first.
        reasons = [f"{b['provider_id']}: {b['reason']}" for b in blocked if b["status"] == "NOT_CONFIGURED"]
        content = PolicyEngine(session).evaluate(THIRD_PARTY_SOURCE, state.settings.usage_mode, "store")
        if not content.allowed:
            reasons.append(f"{THIRD_PARTY_SOURCE}: {content.reason}")
        if not permitted and not reasons:
            reasons = [f"{b['provider_id']}: {b['reason']}" for b in blocked]
        source.append(
            SourceChannelOut(chain_id=chain.id, chain_name=chain.name, ready=bool(permitted), reasons=reasons)
        )
    projects = [
        SmallProjectOut(
            protocol_id=found.protocol.id,
            name=found.protocol.name,
            category=found.protocol.category,
            chain_id=found.claim["chain_id"],
            listed_on=found.claim.get("listed_on"),
            audits=found.claim.get("audits", 0),
            website=found.claim.get("website"),
            github=found.claim.get("github", []),
            found_at=found.found_at,
            contracts=[
                SmallProjectContractOut(
                    contract_id=c.contract.id,
                    address=to_checksum(c.contract.address),
                    role=c.role,
                    verification_status=c.contract.verification_status,
                    analysis_readiness=c.contract.analysis_readiness,
                    contract_name=c.contract_name,
                    snapshot_id=c.contract.latest_snapshot_id,
                    findings=c.findings,
                )
                for c in found.contracts
            ],
        )
        for found in service.small_projects(limit)
    ]
    return SmallProjectsOut(projects=projects, source=source, attribution=ALL_ATTRIBUTION)


@router.post("/discovery/small-projects", status_code=201)
def find_small_projects(body: SmallProjectsInput, principal: SubmitterDep, state: StateDep, session: DbDep) -> JobOut:
    result = JobService(session, queue_app=state.queue_app, sandbox=state.sandbox).submit(
        job_type=JOB_NAME,
        idempotency_key=f"api:{JOB_NAME}:{uuid7()}",
        payload=body.model_dump(mode="json"),
        requested_by=principal.user_id,
        correlation_id=correlation_id_var.get(),
        usage_mode=state.settings.usage_mode,
    )
    session.commit()
    return JobOut.model_validate(result.job)


@router.get("/protocols")
def list_protocols(
    _: ReaderDep,
    service: ServiceDep,
    category: Annotated[str | None, Query(max_length=60)] = None,
    confidence: Confidence = None,
    q: Annotated[str | None, Query(max_length=100, pattern=r"^[^\x00]*$")] = None,
    chain_id: Annotated[int | None, Query(gt=0)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: uuid.UUID | None = None,
) -> Page[ProtocolOut]:
    page = service.protocols(
        category=category, confidence=confidence, search=q, chain_id=chain_id, limit=limit, cursor=cursor
    )
    return Page[ProtocolOut](items=[ProtocolOut.model_validate(p) for p in page.items], next_cursor=page.next_cursor)


@router.post("/protocols", status_code=201)
def submit_protocol(
    body: ProtocolIn, principal: SubmitterDep, state: StateDep, service: ServiceDep, session: DbDep
) -> ProtocolOut:
    protocol = service.operator_protocol(
        slug=body.slug, name=body.name, category=body.category, website_url=body.website_url,
        docs_url=body.docs_url, evidence_url=body.evidence_url, usage_mode=state.settings.usage_mode,
        by=principal.user_id,
    )  # fmt: skip
    session.commit()
    return ProtocolOut.model_validate(protocol)


@router.get("/protocols/{protocol_id}")
def get_protocol(protocol_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> ProtocolDetailOut:
    protocol, chain_ids, observations = service.protocol(protocol_id)
    return ProtocolDetailOut(
        protocol=ProtocolOut.model_validate(protocol),
        confidence_basis=protocol.confidence_basis or {},
        chain_ids=chain_ids,
        evidence=[ObservationOut.model_validate(o) for o in observations],
    )
