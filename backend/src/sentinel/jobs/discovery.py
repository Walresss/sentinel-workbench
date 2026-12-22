"""Discovery job types and the campaign scheduler step.

- ``campaign.cycle`` (core): one run of an approved campaign. Seeds run inline (no network); for every on-chain
  method and chain it looks for a READY provider and either submits an ``indexer.range`` child job or records an
  explicit gap with each provider's status (e.g. NOT_CONFIGURED). It never pretends on-chain discovery happened.
- ``indexer.range`` (ingest): bounded, resumable indexing of the campaign's seeded watches on one chain through one
  provider, followed by a limited code-presence check of new contracts.
- ``provider.health_check`` (ingest): ``eth_chainId`` + finalized block. A provider that is not READY is reported
  with its status and is never contacted (and its secret is never read).
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session, sessionmaker

from sentinel.compliance.policy import UsageMode
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.repositories import CampaignRepository, ChainRepository, ProviderRepository
from sentinel.db.session import transaction
from sentinel.discovery.confidence import load_rules
from sentinel.discovery.indexer import ChainIndexer, WatchProgress, watches_for
from sentinel.discovery.listing import ListingReport, run_listing_discovery
from sentinel.discovery.seeds import COMPONENT_ID as SEED_COMPONENT
from sentinel.discovery.seeds import PROVIDER_ID as SEED_PROVIDER
from sentinel.discovery.seeds import load_seeds
from sentinel.discovery.service import DiscoveryService, Provenance
from sentinel.jobs.context import JobContext
from sentinel.jobs.service import JobService
from sentinel.jobs.types import JobType, register
from sentinel.providers.defillama import GetTransport, open_defillama
from sentinel.providers.evm import open_evm_provider
from sentinel.providers.jsonrpc import Transport
from sentinel.providers.status import ProviderStatusService
from sentinel.research.campaigns import ONCHAIN_METHODS, CampaignService, ensure_runnable, policy_of
from sentinel.sandbox.runner import build_sandbox_runner
from sentinel.secrets import SecretProvider, build_secret_provider

logger = logging.getLogger("sentinel.discovery")
DISCOVERY_COMPONENT = "internal:discovery-engine"
INDEXER_JOB = "indexer.range"

# Test seam: integration tests inject a transport that talks to an in-process fixture JSON-RPC server. Production
# code never sets it, so the standard-library transport is used.
_transport_override: Transport | None = None
_get_transport_override: GetTransport | None = None


def set_transport_override(transport: Transport | None) -> None:
    global _transport_override  # test-only seam, see above
    _transport_override = transport


def set_get_transport_override(transport: GetTransport | None) -> None:
    global _get_transport_override  # test-only seam (REST metadata providers)
    _get_transport_override = transport


def _runtime() -> tuple[Settings, Any]:
    from sentinel.jobs.executor import get_runtime

    runtime = get_runtime()
    return runtime.settings, runtime.queue_app


class CycleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    campaign_id: uuid.UUID


class IndexerInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    campaign_id: uuid.UUID
    chain_id: int = Field(gt=0)
    provider_id: str = Field(min_length=1, max_length=64)
    policy_revision: int = Field(ge=1)


class HealthInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider_id: str = Field(min_length=1, max_length=64)


class ListingInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider_id: str = Field(default="defillama", min_length=1, max_length=64)
    max_protocols: int | None = Field(default=None, ge=1, le=200)
    min_tvl_usd: float | None = Field(default=None, ge=0)


def campaign_cycle(ctx: JobContext, payload: CycleInput) -> dict[str, Any]:
    settings, queue_app = _runtime()
    secrets = build_secret_provider(settings)
    now = datetime.now(UTC)
    with transaction(ctx.factory) as session:
        campaign = ensure_runnable(CampaignRepository(session).get(payload.campaign_id), now)
        policy = policy_of(campaign)
        revision = campaign.policy_revision
    usage: UsageMode = policy.usage_mode
    result: dict[str, Any] = {
        "campaign_id": str(payload.campaign_id),
        "policy_revision": revision,
        "usage_mode": usage,
        "seed": None,
        "onchain": [],
        "child_jobs": [],
        "data_origin": "seed database (config/discovery/seeds) and READY providers only",
    }
    seeds = load_seeds(settings.seeds_dir)
    if "seed" in policy.discovery_methods:
        rules = load_rules(settings.confidence_rules_path)
        with transaction(ctx.factory) as session:
            report = DiscoveryService(session, rules).run_seeds(
                seeds,
                chains=policy.chains,
                protocols=policy.sources.protocols,
                prov=Provenance(
                    SEED_COMPONENT, SEED_PROVIDER, usage, campaign_id=payload.campaign_id, job_id=ctx.job_id
                ),
            )
        result["seed"] = report.__dict__
        for skipped_chain in report.skipped_chains:
            ctx.record_gap(skipped_chain)
    onchain = [m for m in policy.discovery_methods if m in ONCHAIN_METHODS]
    for chain_id in policy.chains if onchain else []:
        ctx.check_abort()
        with transaction(ctx.factory) as session:
            chain = ChainRepository(session).get(chain_id)
            entry: dict[str, Any] = {"chain_id": chain_id, "methods": onchain}
            if chain is None or not chain.enabled:
                entry["status"] = "CHAIN_DISABLED"
                ctx.record_gap(f"chain {chain_id}: not enabled in the chain registry; on-chain discovery skipped")
                result["onchain"].append(entry)
                continue
            watches = watches_for(seeds.for_protocols(policy.sources.protocols), chain_id, set(onchain))
            if not watches:
                entry["status"] = "NO_WATCHES"
                entry["note"] = "no seeded registry/factory/deployer for this chain and method set"
                result["onchain"].append(entry)
                continue
            ready, skipped = ProviderStatusService(session, secrets).candidates(
                "onchain_logs", chain_id, usage, policy.provider_allowlist or None
            )
            entry["providers"] = [{"id": s.provider_id, "status": s.status.value, "reason": s.reason} for s in skipped]
            if not ready:
                entry["status"] = "NO_READY_PROVIDER"
                statuses = ", ".join(f"{s.provider_id}={s.status.value}" for s in skipped) or "none configured"
                ctx.record_gap(f"chain {chain_id}: on-chain discovery not run, no READY provider ({statuses})")
                result["onchain"].append(entry)
                continue
            chosen = ready[0]
            child = JobService(session, queue_app=queue_app, sandbox=build_sandbox_runner(settings)).submit(
                job_type=INDEXER_JOB,
                idempotency_key=f"indexer:{payload.campaign_id}:{chain_id}:{ctx.job_id}",
                payload={
                    "campaign_id": str(payload.campaign_id),
                    "chain_id": chain_id,
                    "provider_id": chosen.provider_id,
                    "policy_revision": revision,
                },
                requested_by=None,
                correlation_id=ctx.correlation_id,
                usage_mode=usage,
                actor_type="system",
                campaign_id=payload.campaign_id,
                parent_job_id=ctx.job_id,
            )
            entry.update(status="SUBMITTED", provider_id=chosen.provider_id, job_id=str(child.job.id))
            result["child_jobs"].append(str(child.job.id))
            result["onchain"].append(entry)
    with transaction(ctx.factory) as session:
        for chain_id in policy.chains:
            chain = ChainRepository(session).get(chain_id)
            if chain is not None:
                chain.last_discovery_at = datetime.now(UTC)
    return result


def indexer_range(ctx: JobContext, payload: IndexerInput) -> dict[str, Any]:
    settings, _ = _runtime()
    secrets: SecretProvider = build_secret_provider(settings)
    return run_indexer(ctx, payload, settings=settings, secrets=secrets, transport=_transport_override)


def run_indexer(
    ctx: JobContext, payload: IndexerInput, *, settings: Settings, secrets: SecretProvider, transport: Transport | None
) -> dict[str, Any]:
    now = datetime.now(UTC)
    with transaction(ctx.factory) as session:
        campaign = ensure_runnable(CampaignRepository(session).get(payload.campaign_id), now)
        if campaign.policy_revision != payload.policy_revision:
            raise SentinelError(ErrorClass.POLICY_BLOCKED, "campaign policy changed since this job was submitted")
        policy = policy_of(campaign)
        if payload.chain_id not in policy.chains:
            raise SentinelError(ErrorClass.SCOPE_BLOCKED, "chain is outside the campaign scope")
        if policy.provider_allowlist and payload.provider_id not in policy.provider_allowlist:
            raise SentinelError(ErrorClass.POLICY_BLOCKED, "provider is not in the campaign provider_allowlist")
        chain = ChainRepository(session).get(payload.chain_id)
        if chain is None or not chain.enabled:
            raise SentinelError(ErrorClass.SCOPE_BLOCKED, f"chain {payload.chain_id} is not enabled")
    usage: UsageMode = policy.usage_mode
    seeds = load_seeds(settings.seeds_dir)
    rules = load_rules(settings.confidence_rules_path)
    chain_range = policy.range_for(payload.chain_id)
    with transaction(ctx.factory) as session:
        row = ProviderRepository(session).get(payload.provider_id)
        if row is None or row.chain_id != payload.chain_id:
            raise SentinelError(ErrorClass.INVALID_INPUT, "provider does not serve this chain")
        rpc = open_evm_provider(
            session,
            ctx.factory,
            row,
            settings=settings,
            secrets=secrets,
            usage_mode=usage,
            allowed_call_selectors=seeds.view_selectors(),
            max_calls=policy.budgets.max_provider_calls_per_run,
            transport=transport,
        )
    rpc.verify_chain_id()
    indexer = ChainIndexer(
        ctx.factory, rpc, rules, usage_mode=usage, campaign_id=payload.campaign_id, job_id=ctx.job_id
    )
    methods = {m for m in policy.discovery_methods if m in ONCHAIN_METHODS}
    watches = watches_for(seeds.for_protocols(policy.sources.protocols), payload.chain_id, methods)
    start_block = chain_range.start_block
    if start_block is None:
        start_block = max(rpc.finalized_block().number - chain_range.lookback_blocks + 1, 0)
    progress: list[WatchProgress] = []
    budget_hit = False
    for watch in watches:
        ctx.check_abort()
        ctx.heartbeat()
        try:
            if watch.kind == "factory":
                progress.append(
                    indexer.advance_factory(watch, start_block=start_block, max_blocks=chain_range.max_blocks_per_run)
                )
            elif watch.kind == "registry":
                progress.append(indexer.read_registry(watch))
            else:
                progress.append(
                    indexer.advance_deployer(
                        watch, start_block=start_block, max_blocks=min(chain_range.max_blocks_per_run, 500)
                    )
                )
        except SentinelError as exc:
            if exc.error_class is ErrorClass.BUDGET_EXHAUSTED:
                ctx.record_gap(f"{watch.key}: {exc.safe_message}; remaining watches resume next cycle")
                budget_hit = True
                break
            if exc.error_class in (ErrorClass.PERMANENT, ErrorClass.INVALID_RESPONSE):
                ctx.record_gap(f"{watch.key}: {exc.safe_message}")
                progress.append(WatchProgress(watch.key, status="error", note=exc.safe_message))
                continue
            raise  # transient / rate limited: the job retries; committed chunks are kept by the cursor
    for p in progress:
        for skipped in p.skipped_blocks:
            ctx.record_gap(
                f"{p.watch_key}: blocks {skipped['from']}-{skipped['to']} not indexed, older than the provider serves"
            )
        if p.status == "error" and p.note:
            ctx.record_gap(f"{p.watch_key}: {p.note}")
    checked = 0
    if not budget_hit and policy.budgets.max_code_checks_per_run:
        try:
            checked = indexer.check_code(policy.budgets.max_code_checks_per_run)
        except SentinelError as exc:
            if exc.error_class is not ErrorClass.BUDGET_EXHAUSTED:
                raise
            ctx.record_gap(f"code checks: {exc.safe_message}")
    with transaction(ctx.factory) as session:
        chain = ChainRepository(session).get(payload.chain_id)
        if chain is not None:
            chain.last_discovery_at = datetime.now(UTC)
    return {
        "campaign_id": str(payload.campaign_id),
        "chain_id": payload.chain_id,
        "provider_id": payload.provider_id,
        "component_id": rpc.component_id,
        "watches": [p.__dict__ for p in progress],
        "code_checks": checked,
        "provider_calls": rpc.client.calls_made,
    }


def provider_health_check(ctx: JobContext, payload: HealthInput) -> dict[str, Any]:
    settings, _ = _runtime()
    return run_health_check(
        ctx.factory,
        payload.provider_id,
        settings=settings,
        secrets=build_secret_provider(settings),
        usage_mode=ctx.usage_mode,  # type: ignore[arg-type]
        transport=_transport_override,
    )


def run_health_check(
    factory: sessionmaker[Session],
    provider_id: str,
    *,
    settings: Settings,
    secrets: SecretProvider,
    usage_mode: UsageMode,
    transport: Transport | None,
    get_transport: GetTransport | None = None,
) -> dict[str, Any]:
    with transaction(factory) as session:
        row = ProviderRepository(session).get(provider_id)
        if row is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "provider not found")
        capability = "rpc" if "rpc" in row.capabilities else row.capabilities[0]
        state = ProviderStatusService(session, secrets).state(row, capability, usage_mode)
        out: dict[str, Any] = {"provider_id": provider_id, "chain_id": row.chain_id, "status": state.status.value}
        if not state.ready or row.adapter not in ("jsonrpc", "defillama"):
            return {**out, "contacted": False, "reason": state.reason, "how_to_enable": state.how_to_enable}
        if row.adapter == "defillama":
            llama = open_defillama(session, factory, row, settings=settings, usage_mode=usage_mode, max_calls=3,
                                   transport=get_transport or _get_transport_override)  # fmt: skip
            rpc = None
        else:
            rpc = open_evm_provider(session, factory, row, settings=settings, secrets=secrets, usage_mode=usage_mode,
                                    max_calls=5, transport=transport)  # fmt: skip
    if rpc is None:
        listed = llama.chains()  # small endpoint; response parsed and discarded (nothing stored but call metadata)
        return {**out, "contacted": True, "chains_listed": len(listed), "provider_calls": llama.calls_made}
    rpc.verify_chain_id()
    finalized = rpc.finalized_block()
    return {**out, "contacted": True, "finalized_block": finalized.number, "provider_calls": rpc.client.calls_made}


async def run_campaign_tick() -> None:
    from sentinel.jobs.executor import get_runtime

    runtime = get_runtime()

    def _run() -> None:
        with transaction(runtime.factory) as session:
            report = CampaignService(session).tick(
                queue_app=runtime.queue_app, sandbox=build_sandbox_runner(runtime.settings)
            )
        if report.expired or report.submitted or report.budget_blocked:
            logger.info("campaign scheduler acted", extra=report.__dict__)

    await asyncio.to_thread(_run)


CAMPAIGN_CYCLE = register(
    JobType(
        name="campaign.cycle",
        input_model=CycleInput,
        handler=campaign_cycle,
        queue="core",
        max_attempts=3,
        timeout_seconds=600,
        component_id=DISCOVERY_COMPONENT,
    )
)
INDEXER_RANGE = register(
    JobType(
        name=INDEXER_JOB,
        input_model=IndexerInput,
        handler=indexer_range,
        queue="ingest",
        max_attempts=5,
        timeout_seconds=1800,
        component_id=DISCOVERY_COMPONENT,
    )
)


def run_listing_sync(
    factory: sessionmaker[Session],
    payload: ListingInput,
    *,
    settings: Settings,
    usage_mode: UsageMode,
    campaign_id: uuid.UUID | None = None,
    job_id: uuid.UUID | None = None,
    transport: GetTransport | None = None,
) -> ListingReport:
    """DefiLlama listing discovery (D6). Fetches, then records minimal identifiers in one transaction."""
    with transaction(factory) as session:
        row = ProviderRepository(session).get(payload.provider_id)
        if row is None or row.adapter != "defillama":
            raise SentinelError(ErrorClass.NOT_FOUND, f"no DefiLlama provider {payload.provider_id!r}")
        client = open_defillama(session, factory, row, settings=settings, usage_mode=usage_mode,
                                transport=transport or _get_transport_override)  # fmt: skip
        options = row.options or {}
        service = DiscoveryService(session, load_rules(settings.confidence_rules_path))
        return run_listing_discovery(
            session, service, client, ChainRepository(session).search(),
            prov=Provenance(row.component_id, row.id, usage_mode, campaign_id=campaign_id, job_id=job_id),
            min_tvl_usd=(
                payload.min_tvl_usd if payload.min_tvl_usd is not None else float(options.get("min_tvl_usd", 1e6))
            ),
            max_protocols=payload.max_protocols or int(options.get("max_protocols_per_run", 25)),
            excluded_categories=set(options.get("excluded_categories") or []),
        )  # fmt: skip


def listing_sync(ctx: JobContext, payload: ListingInput) -> dict[str, Any]:
    settings, _ = _runtime()
    report = run_listing_sync(ctx.factory, payload, settings=settings, usage_mode=ctx.usage_mode,  # type: ignore[arg-type]
                              job_id=ctx.job_id)  # fmt: skip
    # The job result is persisted: it carries counts and slugs only, never TVL figures (ADR-036).
    return {
        "provider_id": report.provider_id,
        "protocols_listed": report.protocols_listed,
        "protocols_on_enabled_chains": report.protocols_on_enabled_chains,
        "protocols_eligible": report.protocols_eligible,
        "recorded": [{"slug": r["slug"], "chain_ids": r["chain_ids"]} for r in report.recorded],
        "new_observations": report.new_observations,
        "duplicates": report.duplicates,
        "evidence_class": "third_party_metadata",
        "attribution": report.attribution,
    }


LISTING_SYNC = register(
    JobType(
        name="discovery.listing_sync",
        input_model=ListingInput,
        handler=listing_sync,
        queue="ingest",
        max_attempts=3,
        timeout_seconds=600,
        component_id="api:defillama-public",
    )
)
PROVIDER_HEALTH_CHECK = register(
    JobType(
        name="provider.health_check",
        input_model=HealthInput,
        handler=provider_health_check,
        queue="ingest",
        max_attempts=1,
        timeout_seconds=120,
        component_id=DISCOVERY_COMPONENT,
    )
)
