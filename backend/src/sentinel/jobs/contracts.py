"""Contract intelligence job types.

- ``contract.acquire`` (ingest): walk the source acquisition chain for one contract. Providers that are disabled or
  not permitted are recorded as blocked; nothing is fetched from them.
- ``contract.onchain_check`` (ingest): proxy detection and change detection through a READY read-only RPC provider
  for the contract's chain. Without one, the contract is marked ``unknown_no_rpc`` and nothing is contacted.
- ``contract.change_sweep`` (ingest): the same check for every contract whose next change check is due.
"""

from __future__ import annotations

import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session, sessionmaker

from sentinel.compliance.policy import UsageMode
from sentinel.contracts.bytecode import BEACON_IMPLEMENTATION_SELECTOR
from sentinel.contracts.service import CONTRACTS_COMPONENT, ContractService
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.config import Settings
from sentinel.core.evm import to_checksum
from sentinel.db.repositories import ChainRepository, ProviderRepository
from sentinel.db.session import transaction
from sentinel.discovery.confidence import load_rules
from sentinel.discovery.service import Discovery, DiscoveryService, Provenance
from sentinel.jobs.context import JobContext
from sentinel.jobs.service import JobService
from sentinel.jobs.types import JobType, register
from sentinel.providers.defillama import GetTransport
from sentinel.providers.evm import open_evm_provider
from sentinel.providers.jsonrpc import Transport
from sentinel.providers.status import ProviderStatusService
from sentinel.sandbox import build_sandbox_runner
from sentinel.secrets import SecretProvider, build_secret_provider

_rpc_transport_override: Transport | None = None
_get_transport_override: GetTransport | None = None


def set_transport_overrides(rpc: Transport | None, get: GetTransport | None) -> None:
    global _rpc_transport_override, _get_transport_override  # test-only seam (fixture chain / fake Sourcify)
    _rpc_transport_override, _get_transport_override = rpc, get


class ContractJobInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    contract_id: uuid.UUID


class AcquireInput(ContractJobInput):
    is_implementation: bool = False  # reached through a proxy; its own proxy claim is not followed again


class SweepInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    limit: int = Field(default=20, ge=1, le=200)


def _settings() -> Settings:
    from sentinel.jobs.executor import get_runtime

    return get_runtime().settings


def run_acquisition(
    factory: sessionmaker[Session],
    contract_id: uuid.UUID,
    *,
    settings: Settings,
    secrets: SecretProvider,
    usage_mode: UsageMode,
    by: uuid.UUID | None = None,
    job_id: uuid.UUID | None = None,
    transport: GetTransport | None = None,
) -> dict[str, Any]:
    with transaction(factory) as session:
        service = ContractService(session, FilesystemArtifactStore(settings.artifact_root))
        record = service.acquire(
            contract_id, factory=factory, settings=settings, secrets=secrets, usage_mode=usage_mode, by=by,
            job_id=job_id, transport=transport or _get_transport_override,
        )  # fmt: skip
        return {
            "contract_id": str(contract_id),
            "outcome": record.outcome,
            "snapshot_id": str(record.snapshot_id) if record.snapshot_id else None,
            "attempts": record.attempts,
            "blocked_providers": record.blocked_providers,
        }


def run_onchain_check(
    factory: sessionmaker[Session],
    contract_id: uuid.UUID,
    *,
    settings: Settings,
    secrets: SecretProvider,
    usage_mode: UsageMode,
    job_id: uuid.UUID | None = None,
    transport: Transport | None = None,
) -> dict[str, Any]:
    with transaction(factory) as session:
        service = ContractService(session, FilesystemArtifactStore(settings.artifact_root))
        contract = service.get(contract_id)
        ready, skipped = ProviderStatusService(session, secrets).candidates("rpc", contract.chain_id, usage_mode, None)
        if not ready:
            service.mark_no_rpc(contract)
            return {
                "contract_id": str(contract_id),
                "contacted": False,
                "proxy_status": contract.proxy_status,
                "reason": "no READY read-only RPC provider for this chain; nothing was contacted",
                "skipped_providers": [{"provider_id": s.provider_id, "status": s.status.value} for s in skipped],
            }
        state = ready[0]
        row = ProviderRepository(session).get(state.provider_id)
        assert row is not None
        rpc = open_evm_provider(
            session, factory, row, settings=settings, secrets=secrets, usage_mode=usage_mode,
            allowed_call_selectors=frozenset({BEACON_IMPLEMENTATION_SELECTOR}), max_calls=12,
            transport=transport or _rpc_transport_override,
        )  # fmt: skip
        rpc.verify_chain_id()
        result = service.inspect_onchain(
            contract_id, rpc, DiscoveryService(session, load_rules(settings.confidence_rules_path)),
            component_id=row.component_id, provider_id=row.id, usage_mode=usage_mode, job_id=job_id,
        )  # fmt: skip
        return {
            "contract_id": str(contract_id),
            "contacted": True,
            "provider_id": row.id,
            "block_number": result.block_number,
            "code_present": result.code_present,
            "code_changed": result.code_changed,
            "proxy": result.proxy,
            "relations_changed": result.relations_changed,
            "evidence": len(result.evidence_ids),
            "provider_calls": rpc.client.calls_made,
        }


def run_change_sweep(
    factory: sessionmaker[Session],
    limit: int,
    *,
    settings: Settings,
    secrets: SecretProvider,
    usage_mode: UsageMode,
    job_id: uuid.UUID | None = None,
    transport: Transport | None = None,
) -> dict[str, Any]:
    """Re-check contracts whose change check is due, on chains that have a READY RPC provider (one transaction per
    contract, so a provider failure keeps the checks already done)."""
    with transaction(factory) as session:
        status = ProviderStatusService(session, secrets)
        chains = [c.id for c in ChainRepository(session).search(enabled=True)]
        ready = [c for c in chains if status.candidates("rpc", c, usage_mode, None)[0]]
        service = ContractService(session, FilesystemArtifactStore(settings.artifact_root))
        due = [c.id for c in service.due_for_change_check(ready, limit)] if ready else []
    changed: list[str] = []
    for contract_id in due:
        result = run_onchain_check(factory, contract_id, settings=settings, secrets=secrets, usage_mode=usage_mode,
                                   job_id=job_id, transport=transport)  # fmt: skip
        if result.get("code_changed") or result.get("relations_changed"):
            changed.append(str(contract_id))
    return {"chains_with_ready_rpc": ready, "checked": len(due), "changed_contracts": changed}


def _follow_proxy(ctx: JobContext, settings: Settings, contract_id: uuid.UUID) -> list[str]:
    """A proxy's own source says little. Ask for the contract that the source provider names as its logic as well.

    The address is the provider's claim (third-party metadata), recorded as such and never as an on-chain relation.
    """
    from sentinel.jobs.executor import get_runtime

    usage_mode: UsageMode = ctx.usage_mode  # type: ignore[assignment]
    started: list[str] = []
    with transaction(ctx.factory) as session:
        contracts = ContractService(session, FilesystemArtifactStore(settings.artifact_root))
        discovery = DiscoveryService(session, load_rules(settings.confidence_rules_path))
        proxy = contracts.get(contract_id)
        snapshot = contracts.snapshot(proxy.latest_snapshot_id) if proxy.latest_snapshot_id else None
        if snapshot is None:
            return started
        prov = Provenance(snapshot.source_component_id, snapshot.provider_id, usage_mode, job_id=ctx.job_id)
        for address in contracts.claimed_implementations(contract_id):
            note = f"logic of {to_checksum(proxy.address)}, as the source provider states"
            target, _ = contracts.register(
                proxy.chain_id, to_checksum(address), usage_mode=usage_mode, by=None, note=note
            )
            for row in contracts.associations(contract_id):
                discovery.record_candidate(
                    Discovery(
                        protocol_slug=row.protocol.canonical_slug, protocol_name=row.protocol.name,
                        chain_id=proxy.chain_id, address=address, role="implementation",
                        method="provider_listing", evidence_type="provider_listing",
                        claim={"address": to_checksum(address), "role": "implementation",
                               "proxy": to_checksum(proxy.address)},
                        evidence={"url": snapshot.retrieval_url, "verification": "unverified third-party metadata"},
                        identity={"source": snapshot.provider_id, "proxy": to_checksum(proxy.address)},
                    ),
                    prov,
                )  # fmt: skip
            if target.latest_snapshot_id is not None:
                continue
            result = JobService(
                session, queue_app=get_runtime().queue_app, sandbox=build_sandbox_runner(settings)
            ).submit(
                job_type="contract.acquire", idempotency_key=f"logic:{ctx.job_id}:{target.id}",
                payload={"contract_id": str(target.id), "is_implementation": True}, requested_by=None,
                actor_type="worker", correlation_id=ctx.correlation_id, usage_mode=usage_mode,
                parent_job_id=ctx.job_id,
            )  # fmt: skip
            started.append(str(result.job.id))
    return started


def contract_acquire(ctx: JobContext, payload: AcquireInput) -> dict[str, Any]:
    settings = _settings()
    result = run_acquisition(ctx.factory, payload.contract_id, settings=settings,
                             secrets=build_secret_provider(settings), usage_mode=ctx.usage_mode,  # type: ignore[arg-type]
                             job_id=ctx.job_id)  # fmt: skip
    if result["blocked_providers"]:
        blocked = ", ".join(f"{b['provider_id']}={b['status']}" for b in result["blocked_providers"])
        ctx.record_gap(f"source providers not used: {blocked}")
    if result["outcome"] == "ACQUIRED":
        from sentinel.jobs.analysis import request_analysis
        from sentinel.jobs.executor import get_runtime

        with transaction(ctx.factory) as session:
            submitted = request_analysis(
                session, FilesystemArtifactStore(settings.artifact_root), get_runtime().queue_app,
                build_sandbox_runner(settings), uuid.UUID(result["snapshot_id"]), "sentinel-lexical",
                usage_mode=ctx.usage_mode, requested_by=None,  # type: ignore[arg-type]
                correlation_id=ctx.correlation_id, parent_job_id=ctx.job_id,
            )  # fmt: skip
            result["analysis_job_id"] = str(submitted.job.id)
        if not payload.is_implementation:
            result["implementation_jobs"] = _follow_proxy(ctx, settings, payload.contract_id)
    return result


def contract_onchain_check(ctx: JobContext, payload: ContractJobInput) -> dict[str, Any]:
    settings = _settings()
    result = run_onchain_check(ctx.factory, payload.contract_id, settings=settings,
                               secrets=build_secret_provider(settings), usage_mode=ctx.usage_mode,  # type: ignore[arg-type]
                               job_id=ctx.job_id)  # fmt: skip
    if not result["contacted"]:
        ctx.record_gap(result["reason"])
    return result


def contract_change_sweep(ctx: JobContext, payload: SweepInput) -> dict[str, Any]:
    settings = _settings()
    return run_change_sweep(ctx.factory, payload.limit, settings=settings, secrets=build_secret_provider(settings),
                            usage_mode=ctx.usage_mode, job_id=ctx.job_id)  # type: ignore[arg-type]  # fmt: skip


CONTRACT_CHANGE_SWEEP = register(
    JobType(
        name="contract.change_sweep",
        input_model=SweepInput,
        handler=contract_change_sweep,
        queue="ingest",
        max_attempts=3,
        timeout_seconds=900,
        component_id=CONTRACTS_COMPONENT,
    )
)
CONTRACT_ACQUIRE = register(
    JobType(
        name="contract.acquire",
        input_model=AcquireInput,
        handler=contract_acquire,
        queue="ingest",
        max_attempts=3,
        timeout_seconds=300,
        component_id=CONTRACTS_COMPONENT,
    )
)
CONTRACT_ONCHAIN_CHECK = register(
    JobType(
        name="contract.onchain_check",
        input_model=ContractJobInput,
        handler=contract_onchain_check,
        queue="ingest",
        max_attempts=3,
        timeout_seconds=300,
        component_id=CONTRACTS_COMPONENT,
    )
)
