"""LIVE on-chain validation on Ethereum mainnet — opt-in only (SENTINEL_LIVE_PROVIDER_ID).

Read-only JSON-RPC calls through the configured provider, within its rate limit and daily quota, written to the
throw-away test database. Assertions check structure and facts that the seed database cites from official sources.
Reorg handling, provider failures and rate limiting are NOT exercised here: they stay fixture-tested.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from functools import partial
from typing import Any

import pytest
from sqlalchemy.orm import Session, sessionmaker

from sentinel.chains.service import ChainService
from sentinel.compliance.registry import load_registry, sync_registry
from sentinel.contracts.service import ContractService
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import to_checksum
from sentinel.db.models import Chain, DiscoveryObservation
from sentinel.db.repositories import DiscoveryRepository, IndexerRepository, ProviderRepository
from sentinel.db.session import transaction
from sentinel.discovery.confidence import load_rules
from sentinel.discovery.indexer import ChainIndexer, WatchProgress, watches_for
from sentinel.discovery.seeds import COMPONENT_ID, PROVIDER_ID, SeedFactory, SeedSet, load_seeds
from sentinel.discovery.service import DiscoveryService, Provenance
from sentinel.jobs.contracts import run_change_sweep, run_onchain_check
from sentinel.providers.catalog import load_provider_catalog, sync_providers
from sentinel.providers.evm import EvmRpc, open_evm_provider
from sentinel.secrets import build_secret_provider

LIVE_PROVIDER = os.environ.get("SENTINEL_LIVE_PROVIDER_ID", "")
MAINNET = 1
RECENT_BLOCKS = 2000  # under seven hours; inside the provider's validated log window
AAVE_POOL = "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2"
AAVE_PROVIDER = "0x2f39d218133AFaB8F2B819B1066c7E434Ad94E9e"
UNISWAP_V2_FACTORY = "0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f"
pytestmark = [
    pytest.mark.live,
    pytest.mark.integration,
    pytest.mark.skipif(
        LIVE_PROVIDER != "rpc_ethereum_publicnode", reason="set SENTINEL_LIVE_PROVIDER_ID=rpc_ethereum_publicnode"
    ),
]


@pytest.fixture(scope="module")
def seeds(settings: Settings) -> SeedSet:
    return load_seeds(settings.seeds_dir)


@pytest.fixture(scope="module")
def ready(factory: sessionmaker[Session], settings: Settings, seeds: SeedSet) -> sessionmaker[Session]:
    with transaction(factory) as session:
        sync_registry(session, load_registry(settings.compliance_registry_path))
    with transaction(factory) as session:
        ChainService(session).import_chains(
            settings.chain_data_dir, settings.chains_enabled_path, usage_mode=settings.usage_mode, actor_id=None
        )
    with transaction(factory) as session:
        sync_providers(session, load_provider_catalog(settings.providers_config_path))
    with transaction(factory) as session:
        DiscoveryService(session, load_rules(settings.confidence_rules_path)).run_seeds(
            seeds, chains=[MAINNET], protocols=None, prov=Provenance(COMPONENT_ID, PROVIDER_ID, settings.usage_mode)
        )
    return factory


def open_rpc(factory: sessionmaker[Session], settings: Settings, seeds: SeedSet) -> EvmRpc:
    with transaction(factory) as session:
        row = ProviderRepository(session).get(LIVE_PROVIDER)
        assert row is not None
        return open_evm_provider(
            session, factory, row, settings=settings, secrets=build_secret_provider(settings),
            usage_mode=settings.usage_mode, allowed_call_selectors=seeds.view_selectors(), max_calls=200,
        )  # fmt: skip


def indexer(factory: sessionmaker[Session], settings: Settings, rpc: EvmRpc) -> ChainIndexer:
    rules = load_rules(settings.confidence_rules_path)
    return ChainIndexer(factory, rpc, rules, usage_mode=settings.usage_mode, campaign_id=None, job_id=None)


def with_job_retries[T](step: Callable[[], T], attempts: int = 6) -> tuple[T, int]:
    """Retry transient refusals the way the job executor does; committed chunks are kept by the cursor."""
    for refused in range(attempts):
        try:
            return step(), refused
        except SentinelError as exc:
            if exc.error_class is not ErrorClass.TRANSIENT or refused == attempts - 1:
                raise
            time.sleep(2.0 * (refused + 1))
    raise AssertionError("unreachable")


def observations(factory: sessionmaker[Session], method: str) -> list[DiscoveryObservation]:
    with factory() as session:
        return [o for o in session.query(DiscoveryObservation).all() if o.method == method]


def test_live_registry_read_confirms_the_seeded_aave_provider(
    ready: sessionmaker[Session], settings: Settings, seeds: SeedSet
) -> None:
    rpc = open_rpc(ready, settings, seeds)
    rpc.verify_chain_id()
    watch = next(w for w in watches_for(seeds.for_protocols(["aave-v3"]), MAINNET, {"registry"}))
    progress = indexer(ready, settings, rpc).read_registry(watch)
    assert progress.status == "ok" and progress.candidates_seen >= 1
    listed = observations(ready, "registry")
    assert AAVE_PROVIDER in {o.claim["address"] for o in listed}  # the official address book entry is on-chain
    assert all(o.evidence_class == "onchain_observation" and o.provider_id == LIVE_PROVIDER for o in listed)
    print(f"\nLIVE registry at block {progress.to_block}: {[o.claim['address'] for o in listed]}")


def test_live_factory_events_are_indexed_completely_and_once(
    ready: sessionmaker[Session], settings: Settings, seeds: SeedSet
) -> None:
    rpc = open_rpc(ready, settings, seeds)
    start = rpc.finalized_block().number - RECENT_BLOCKS
    watch = next(w for w in watches_for(seeds.for_protocols(["uniswap-v2"]), MAINNET, {"factory"}))
    spec = watch.spec
    assert isinstance(spec, SeedFactory)

    def cursor() -> int:
        with ready() as session:
            return next(c.last_block for c in IndexerRepository(session).cursors(MAINNET) if c.watch_key == watch.key)

    def step() -> WatchProgress:
        return indexer(ready, settings, rpc).advance_factory(watch, start_block=start, max_blocks=RECENT_BLOCKS // 2)

    first, refused = with_job_retries(step)
    halfway = cursor()
    assert first.status == "ok" and not first.skipped_blocks and halfway >= start + RECENT_BLOCKS // 2 - 1
    second, refused_again = with_job_retries(step)
    end = cursor()
    assert second.status == "ok" and end >= start + RECENT_BLOCKS - 1 and end >= halfway

    # Independent read of the same range: nothing missed, nothing invented, nothing stored twice.
    expected: list[tuple[bytes, int]] = []
    for low in range(start, end + 1, rpc.max_log_range):
        high = min(low + rpc.max_log_range - 1, end)
        logs, _ = with_job_retries(partial(rpc.get_logs, [spec.raw], [spec.topic0], low, high))
        expected += [(log.tx_hash, log.log_index) for log in logs]
    pairs = observations(ready, "factory")
    assert sorted((o.tx_hash or b"", o.log_index or 0) for o in pairs) == sorted(expected)
    assert pairs, "no PairCreated event in about seven hours"
    assert all(o.evidence_class == "onchain_observation" and o.block_hash for o in pairs)
    print(f"\nLIVE factory {start}-{end}: {len(pairs)} PairCreated events, {rpc.client.calls_made} calls, "
          f"{refused + refused_again} transient refusals")  # fmt: skip


def test_live_code_checks_and_proxy_detection(ready: sessionmaker[Session], settings: Settings, seeds: SeedSet) -> None:
    results: dict[str, dict[str, Any]] = {}

    def service(session: Session) -> ContractService:
        return ContractService(session, FilesystemArtifactStore(settings.artifact_root))

    ids = {}
    with ready() as session:
        for address in (AAVE_POOL, AAVE_PROVIDER, UNISWAP_V2_FACTORY):
            ids[address] = service(session).by_address(MAINNET, address).id
    for address, contract_id in ids.items():
        results[address] = run_onchain_check(
            ready, contract_id, settings=settings, secrets=build_secret_provider(settings),
            usage_mode=settings.usage_mode,
        )  # fmt: skip
        assert results[address]["contacted"] is True and results[address]["code_present"] is True
        assert results[address]["provider_id"] == LIVE_PROVIDER
    assert results[AAVE_POOL]["proxy"] is True
    assert results[UNISWAP_V2_FACTORY]["proxy"] is False
    again = run_onchain_check(ready, ids[AAVE_POOL], settings=settings, secrets=build_secret_provider(settings),
                              usage_mode=settings.usage_mode)  # fmt: skip
    assert again["evidence"] == 0 and not again["code_changed"]  # an unchanged contract adds no evidence
    sweep = run_change_sweep(ready, 5, settings=settings, secrets=build_secret_provider(settings),
                             usage_mode=settings.usage_mode)  # fmt: skip
    assert sweep["chains_with_ready_rpc"] == [MAINNET] and sweep["checked"] == 0  # nothing is due yet

    with ready() as session:
        pool = service(session).get(ids[AAVE_POOL])
        relations = [(r.relation, to_checksum(t.address), r.valid_from_block)
                     for r, s, t in service(session).relations(pool.id) if s.id == pool.id]  # fmt: skip
        assert pool.kind == "proxy" and any(r[0] == "implementation" for r in relations)
        assert pool.analysis_readiness == "SOURCE_UNAVAILABLE"  # bytecode alone is never called source
        rows = DiscoveryRepository(session).associations_of_contract(pool.id)
        assert rows and all(a.confidence == "HIGH" for a in rows)
        print(f"\nLIVE Aave v3 Pool: {relations}; compiler hint {pool.compiler_hint}")
        for address, contract_id in ids.items():
            c = service(session).get(contract_id)
            print(f"LIVE {address}: kind={c.kind} compiler={c.compiler_hint} block={c.code_checked_block}")


def test_live_chain_status_is_reported(ready: sessionmaker[Session], settings: Settings) -> None:
    with ready() as session:
        chain = session.get(Chain, MAINNET)
        assert chain is not None
        view = ChainService(session).describe(chain, build_secret_provider(settings), settings.usage_mode)
        assert view.data_availability == "READY" and LIVE_PROVIDER in view.onchain_access
