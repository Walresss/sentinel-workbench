"""``discovery.small_projects`` (ingest): small projects, their contracts and the published source (ADR-047).

One run looks at projects that no earlier run looked at. Contracts of earlier runs that still have no source are asked
for again first, so a key stored later catches up. Retrieval itself is the normal ``contract.acquire`` job, which starts
the lexical scan. Where the chain has a READY RPC provider, the read-only on-chain check runs as well.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy.orm import Session, sessionmaker

from sentinel.compliance.policy import PolicyEngine, UsageMode
from sentinel.contracts.service import ContractService
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import to_checksum
from sentinel.db.repositories import ChainRepository, DiscoveryRepository, ProviderRepository
from sentinel.db.session import transaction
from sentinel.discovery.confidence import load_rules
from sentinel.discovery.listing import chain_mapping
from sentinel.discovery.service import DiscoveryService, Provenance
from sentinel.discovery.small_projects import (
    ALL_ATTRIBUTION,
    SCAN,
    ProjectReport,
    find_addresses,
    record,
    select,
)
from sentinel.jobs.context import JobContext
from sentinel.jobs.service import JobService
from sentinel.jobs.types import JobType, register
from sentinel.providers.coingecko import CoinGeckoClient
from sentinel.providers.defillama import GetTransport, open_defillama
from sentinel.providers.llama_adapters import LlamaAdaptersClient
from sentinel.providers.rest import RestClient, open_rest
from sentinel.providers.status import ProviderStatusService
from sentinel.sandbox import build_sandbox_runner
from sentinel.secrets import SecretProvider, build_secret_provider

JOB_NAME = "discovery.small_projects"
_LLAMA, _ADAPTERS, _GECKO = "defillama", "defillama_adapters", "coingecko"
_NAMES = {_ADAPTERS: "DefiLlama adapter files", _GECKO: "CoinGecko"}


class SmallProjectsInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    chain_id: int | None = Field(default=None, gt=0)
    min_tvl_usd: float = Field(default=300, ge=0, le=1e12)
    max_tvl_usd: float = Field(default=5000, gt=0, le=1e12)
    max_projects: int = Field(default=10, ge=1, le=50)

    @model_validator(mode="after")
    def _range(self) -> SmallProjectsInput:
        if self.min_tvl_usd > self.max_tvl_usd:
            raise ValueError("the lowest TVL is above the highest")
        return self


def run_small_projects(
    factory: sessionmaker[Session],
    payload: SmallProjectsInput,
    *,
    settings: Settings,
    secrets: SecretProvider,
    usage_mode: UsageMode,
    job_id: uuid.UUID | None = None,
    transport: GetTransport | None = None,
    check_abort: Callable[[], None] = lambda: None,
) -> dict[str, Any]:
    """Finds and records; starts no other job. The result holds no TVL figure (ADR-036)."""
    gaps: list[str] = []
    with transaction(factory) as session:
        rows = {row.id: row for row in ProviderRepository(session).search()}
        if _LLAMA not in rows:
            raise SentinelError(ErrorClass.NOT_FOUND, "DefiLlama is not in the provider configuration")
        status = ProviderStatusService(session, secrets)
        llama = open_defillama(session, factory, rows[_LLAMA], settings=settings, usage_mode=usage_mode,
                               transport=transport)  # fmt: skip
        PolicyEngine(session).require(rows[_LLAMA].component_id, usage_mode, "store")
        clients: dict[str, RestClient] = {}
        for provider_id, name in _NAMES.items():
            row = rows.get(provider_id)
            state = status.state(row, row.capabilities[0], usage_mode) if row else None
            if row is None or state is None or not state.ready:
                gaps.append(f"{name} was not asked: {state.reason if state else 'not in the configuration'}")
                continue
            clients[provider_id] = open_rest(session, factory, row, name=name, settings=settings,
                                             usage_mode=usage_mode, max_calls=payload.max_projects * 3,
                                             transport=transport)  # fmt: skip
        registry = ChainRepository(session).search()
        enabled = {c.id for c in registry if c.enabled}
        known = DiscoveryRepository(session).slugs_seen_by(SCAN)
        excluded = set((rows[_LLAMA].options or {}).get("excluded_categories") or [])
        provenance = {
            p: Provenance(rows[p].component_id, p, usage_mode, job_id=job_id) for p in (_LLAMA, *clients)
        }  # fmt: skip
        session.expunge_all()
    if payload.chain_id is not None and payload.chain_id not in enabled:
        raise SentinelError(ErrorClass.INVALID_INPUT, f"chain {payload.chain_id} is switched off in the chain registry")

    adapters = LlamaAdaptersClient(clients[_ADAPTERS]) if _ADAPTERS in clients else None
    gecko = CoinGeckoClient(clients[_GECKO]) if _GECKO in clients else None
    mapping = chain_mapping(llama.chains(), registry)
    chosen, matching = select(
        llama.protocols(), mapping, chain_id=payload.chain_id, min_tvl_usd=payload.min_tvl_usd,
        max_tvl_usd=payload.max_tvl_usd, excluded_categories=excluded, known=known, limit=payload.max_projects,
    )  # fmt: skip
    projects: list[ProjectReport] = []
    for protocol, chain_id in chosen:
        check_abort()
        addresses, problems, again = find_addresses(protocol, chain_id, adapters, gecko)
        report = ProjectReport(protocol.slug, protocol.name, chain_id, protocol.audits, problems=problems)
        projects.append(report)
        if again:
            problems.append("nothing was recorded; the next search looks at this project again")
            continue
        with transaction(factory) as session:
            service = DiscoveryService(session, load_rules(settings.confidence_rules_path))
            stored = record(service, protocol, chain_id, addresses, provenance,
                            tvl_range=(payload.min_tvl_usd, payload.max_tvl_usd))  # fmt: skip
            for association_id, item in stored:
                contract = service.candidate(uuid.UUID(association_id))[0].contract
                report.contracts.append(
                    {"contract_id": str(contract.id), "address": to_checksum(item.address), "role": item.role,
                     "source": item.source}
                )  # fmt: skip
    return {
        "projects_matching": matching,
        "projects": [vars(p) for p in projects],
        "without_address": sum(not p.contracts for p in projects),
        "gaps": gaps,
        "evidence_class": "third_party_metadata",
        "attribution": ALL_ATTRIBUTION,
    }


def _follow_up(ctx: JobContext, settings: Settings, secrets: SecretProvider, limit: int) -> dict[str, Any]:
    """Ask for source (and an on-chain check) of every found contract that still has none."""
    from sentinel.jobs.executor import get_runtime

    usage_mode: UsageMode = ctx.usage_mode  # type: ignore[assignment]
    submitted: list[str] = []
    blocked: dict[int, list[dict[str, Any]]] = {}
    with transaction(ctx.factory) as session:
        contracts = ContractService(session, FilesystemArtifactStore(settings.artifact_root))
        status = ProviderStatusService(session, secrets)
        jobs = JobService(session, queue_app=get_runtime().queue_app, sandbox=build_sandbox_runner(settings))
        channels: dict[int, bool] = {}
        rpc: dict[int, bool] = {}
        waiting = DiscoveryRepository(session).contracts_without_source(SCAN, limit)
        for contract in waiting:
            chain_id = contract.chain_id
            if chain_id not in channels:
                permitted, refused = contracts.source_channels(chain_id, secrets, usage_mode)
                channels[chain_id] = bool(permitted)
                rpc[chain_id] = bool(status.candidates("rpc", chain_id, usage_mode, None)[0])
                if not permitted:
                    blocked[chain_id] = refused
            wanted = ["contract.acquire"] if channels[chain_id] else []
            if rpc[chain_id] and contract.code_checked_block is None:
                wanted.append("contract.onchain_check")
            for job_type in wanted:
                result = jobs.submit(
                    job_type=job_type, idempotency_key=f"small:{ctx.job_id}:{contract.id}",
                    payload={"contract_id": str(contract.id)}, requested_by=None, actor_type="worker",
                    correlation_id=ctx.correlation_id, usage_mode=usage_mode, parent_job_id=ctx.job_id,
                )  # fmt: skip
                submitted.append(str(result.job.id))
    for chain_id, refused in blocked.items():
        why = "; ".join(f"{b['provider_id']}: {b['reason']}" for b in refused)
        ctx.record_gap(f"no source was asked for on chain {chain_id}: {why}")
    return {"contracts_waiting_for_source": len(waiting), "jobs_started": submitted}


def small_projects(ctx: JobContext, payload: SmallProjectsInput) -> dict[str, Any]:
    from sentinel.jobs.executor import get_runtime

    settings = get_runtime().settings
    secrets = build_secret_provider(settings)
    result = run_small_projects(
        ctx.factory, payload, settings=settings, secrets=secrets, usage_mode=ctx.usage_mode,  # type: ignore[arg-type]
        job_id=ctx.job_id, transport=_transport_override, check_abort=ctx.check_abort,
    )  # fmt: skip
    for gap in result.pop("gaps"):
        ctx.record_gap(gap)
    return {**result, **_follow_up(ctx, settings, secrets, limit=payload.max_projects * 10)}


_transport_override: GetTransport | None = None


def set_transport_override(transport: GetTransport | None) -> None:
    global _transport_override  # test-only seam
    _transport_override = transport


SMALL_PROJECTS = register(
    JobType(
        name=JOB_NAME,
        input_model=SmallProjectsInput,
        handler=small_projects,
        queue="ingest",
        max_attempts=2,
        timeout_seconds=1500,
        component_id="api:defillama-public",
    )
)
