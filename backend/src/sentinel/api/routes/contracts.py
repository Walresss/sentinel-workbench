"""/api/v1/contracts and /api/v1/snapshots: contract identity, attested source upload, retrieval and on-chain check
jobs, snapshots with a download-only source viewer, evidence, relations and changes (HTTP mapping only)."""

from __future__ import annotations

import uuid
from pathlib import PurePosixPath
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response

from sentinel.api.contract_schemas import (
    AbiOut,
    AcquisitionOut,
    ContractDetailOut,
    ContractIn,
    ContractOut,
    EvidenceOut,
    ProtocolLinkIn,
    RelationOut,
    SnapshotDetailOut,
    SnapshotOut,
    SourceFileOut,
    SourceUploadIn,
    SourceUploadOut,
    relation_out,
)
from sentinel.api.deps import DbDep, StateDep, require
from sentinel.api.discovery_schemas import CandidateOut, candidate_out
from sentinel.api.schemas import JobOut, Page
from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal
from sentinel.contracts.service import ContractService
from sentinel.contracts.sources import build_bundle, from_standard_json
from sentinel.core.evm import to_checksum
from sentinel.core.ids import uuid7
from sentinel.core.logging import correlation_id_var
from sentinel.discovery.confidence import load_rules
from sentinel.discovery.service import DiscoveryService
from sentinel.jobs.analysis import request_analysis
from sentinel.jobs.service import JobService

router = APIRouter(prefix="/api/v1", tags=["contracts"])
ReaderDep = Annotated[Principal, Depends(require(Permission.READ))]
ManagerDep = Annotated[Principal, Depends(require(Permission.CONTRACTS_MANAGE))]


def _service(state: StateDep, session: DbDep) -> ContractService:
    return ContractService(session, state.artifacts)


ServiceDep = Annotated[ContractService, Depends(_service)]


@router.post("/contracts", status_code=201)
def register_contract(
    body: ContractIn, principal: ManagerDep, state: StateDep, service: ServiceDep, session: DbDep, response: Response
) -> ContractOut:
    contract, created = service.register(
        body.chain_id, body.address, usage_mode=state.settings.usage_mode, by=principal.user_id, note=body.note
    )
    session.commit()
    response.status_code = 201 if created else 200
    return ContractOut.model_validate(contract)


@router.get("/contracts")
def list_contracts(
    _: ReaderDep,
    service: ServiceDep,
    chain_id: Annotated[int | None, Query(gt=0)] = None,
    verification_status: Annotated[str | None, Query(pattern=r"^[A-Z_]{3,40}$")] = None,
    readiness: Annotated[str | None, Query(pattern=r"^[A-Z_]{3,40}$")] = None,
    address: Annotated[str | None, Query(pattern=r"^(0x)?[0-9a-fA-F]{1,40}$")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: uuid.UUID | None = None,
) -> Page[ContractOut]:
    page = service.page(
        chain_id=chain_id, verification_status=verification_status, readiness=readiness, limit=limit, cursor=cursor,
        address_prefix=address,
    )  # fmt: skip
    return Page[ContractOut](items=[ContractOut.model_validate(c) for c in page.items], next_cursor=page.next_cursor)


@router.get("/contracts/by-address/{chain_id}/{address}")
def contract_by_address(chain_id: int, address: str, _: ReaderDep, service: ServiceDep) -> ContractDetailOut:
    return _detail(service, service.by_address(chain_id, address).id)


@router.get("/contracts/{contract_id}")
def get_contract(contract_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> ContractDetailOut:
    return _detail(service, contract_id)


def _detail(service: ContractService, contract_id: uuid.UUID) -> ContractDetailOut:
    contract = service.get(contract_id)
    latest = service.snapshot(contract.latest_snapshot_id) if contract.latest_snapshot_id else None
    return ContractDetailOut(
        contract=ContractOut.model_validate(contract),
        associations=[candidate_out(row) for row in service.associations(contract_id)],
        latest_snapshot=SnapshotOut.model_validate(latest) if latest else None,
        relations=[relation_out(*r) for r in service.relations(contract_id)],
        evidence=[EvidenceOut.model_validate(e) for e in service.evidence(contract_id)[-200:]],
    )


@router.post("/contracts/{contract_id}/sources", status_code=201)
def upload_source(
    contract_id: uuid.UUID, body: SourceUploadIn, principal: ManagerDep, state: StateDep, service: ServiceDep,
    session: DbDep, response: Response,
) -> SourceUploadOut:  # fmt: skip
    if body.standard_json is not None:
        bundle = from_standard_json(
            body.standard_json, compiler_version=body.compiler_version, contract_name=body.contract_name
        )
    else:
        bundle = build_bundle(
            [(f.path, f.content) for f in body.files or []], language=body.language,
            compiler_version=body.compiler_version, settings=body.compiler_settings, contract_name=body.contract_name,
        )  # fmt: skip
    result = service.upload_source(
        contract_id, bundle, body.abi, attestation=body.attestation, usage_mode=state.settings.usage_mode,
        by=principal.user_id,
    )  # fmt: skip
    if result.created:
        request_analysis(
            session, state.artifacts, state.queue_app, state.sandbox, result.snapshot.id, "sentinel-lexical",
            usage_mode=state.settings.usage_mode, requested_by=None, correlation_id=correlation_id_var.get(),
        )  # fmt: skip
    session.commit()
    response.status_code = 201 if result.created else 200
    return SourceUploadOut(
        created=result.created,
        is_latest=result.is_latest,
        snapshot=SnapshotOut.model_validate(result.snapshot),
        contract=ContractOut.model_validate(service.get(contract_id)),
    )


def _submit(job_type: str, contract_id: uuid.UUID, principal: Principal, state: StateDep, session: DbDep) -> JobOut:
    result = JobService(session, queue_app=state.queue_app, sandbox=state.sandbox).submit(
        job_type=job_type,
        idempotency_key=f"api:{job_type}:{contract_id}:{uuid7()}",
        payload={"contract_id": str(contract_id)},
        requested_by=principal.user_id,
        correlation_id=correlation_id_var.get(),
        usage_mode=state.settings.usage_mode,
    )
    session.commit()
    return JobOut.model_validate(result.job)


@router.post("/contracts/{contract_id}/retrievals", status_code=201)
def request_retrieval(
    contract_id: uuid.UUID, principal: ManagerDep, state: StateDep, service: ServiceDep, session: DbDep
) -> JobOut:
    return _submit("contract.acquire", service.get(contract_id).id, principal, state, session)


@router.post("/contracts/{contract_id}/onchain-checks", status_code=201)
def request_onchain_check(
    contract_id: uuid.UUID, principal: ManagerDep, state: StateDep, service: ServiceDep, session: DbDep
) -> JobOut:
    return _submit("contract.onchain_check", service.get(contract_id).id, principal, state, session)


@router.get("/contracts/{contract_id}/snapshots")
def list_snapshots(contract_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> list[SnapshotOut]:
    return [SnapshotOut.model_validate(s) for s in service.snapshots(contract_id)]


@router.get("/contracts/{contract_id}/relations")
def list_relations(contract_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> list[RelationOut]:
    return [relation_out(*r) for r in service.relations(contract_id)]


@router.get("/contracts/{contract_id}/acquisitions")
def list_acquisitions(contract_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> list[AcquisitionOut]:
    return [AcquisitionOut.model_validate(a) for a in service.acquisitions(contract_id)]


@router.get("/contracts/{contract_id}/changes")
def list_changes(contract_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> list[EvidenceOut]:
    return [EvidenceOut.model_validate(e) for e in service.changes(contract_id)]


@router.get("/snapshots/{snapshot_id}")
def get_snapshot(snapshot_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> SnapshotDetailOut:
    snapshot = service.snapshot(snapshot_id)
    return SnapshotDetailOut(
        snapshot=SnapshotOut.model_validate(snapshot),
        compiler_settings=snapshot.compiler_settings,
        dependency_graph=snapshot.dependency_graph,
        files=[SourceFileOut.model_validate(f) for f in service.files(snapshot_id)],
        diff=service.diff(snapshot_id),
    )


@router.get("/snapshots/{snapshot_id}/abi")
def get_abi(snapshot_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> AbiOut:
    abi, summary = service.abi(snapshot_id)
    return AbiOut(summary=summary, abi=abi)


@router.get("/snapshots/{snapshot_id}/files/{file_id}", response_class=Response)
def download_file(snapshot_id: uuid.UUID, file_id: uuid.UUID, _: ReaderDep, service: ServiceDep) -> Response:
    """Untrusted source as a plain-text download; never rendered or executed by the API origin."""
    path, content = service.file_content(snapshot_id, file_id)
    name = "".join(c if c.isalnum() or c in "._-" else "_" for c in PurePosixPath(path).name)[:100] or "source.txt"
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{name}"',
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
        },
    )


@router.post("/protocols/{protocol_id}/contracts", status_code=201)
def link_protocol(
    protocol_id: uuid.UUID, body: ProtocolLinkIn, principal: ManagerDep, state: StateDep, service: ServiceDep,
    session: DbDep,
) -> CandidateOut:  # fmt: skip
    """Associate a registered contract with a protocol on cited evidence; it stays a candidate until reviewed."""
    discovery = DiscoveryService(session, load_rules(state.settings.confidence_rules_path))
    protocol, _, _ = discovery.protocol(protocol_id)
    contract = service.get(body.contract_id)
    result = discovery.operator_target(
        chain_id=contract.chain_id, address=to_checksum(contract.address), protocol_slug=protocol.canonical_slug,
        protocol_name=protocol.name, role=body.role, evidence_url=body.evidence_url, note=body.note,
        usage_mode=state.settings.usage_mode, by=principal.user_id,
    )  # fmt: skip
    service.assess(contract)
    session.commit()
    row, _, _ = discovery.candidate(result.association_id)
    return candidate_out(row, method="operator_target")
