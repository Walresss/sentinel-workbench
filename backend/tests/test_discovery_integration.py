"""Integration tests on PostgreSQL.

On-chain paths run against ``FixtureChain``, an in-process synthetic JSON-RPC server on 127.0.0.1 (see
tests/fixture_chain.py), through the real HTTP transport. These tests prove the indexer, checkpoints, reorg handling,
deduplication and provider safety logic; they are NOT live blockchain discovery and are never reported as such.
Live provider tests live in tests/live and are skipped unless an authorized provider is configured.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from sentinel.chains.service import ChainService
from sentinel.compliance.registry import load_registry, sync_registry
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import event_topic, keccak256, selector, to_checksum
from sentinel.db.repositories import DiscoveryRepository, IndexerRepository, ProviderRepository
from sentinel.db.session import transaction
from sentinel.discovery.confidence import ConfidenceRules, load_rules
from sentinel.discovery.indexer import ChainIndexer, Watch, watches_for
from sentinel.discovery.seeds import (
    COMPONENT_ID as SEED_COMPONENT,
)
from sentinel.discovery.seeds import (
    PROVIDER_ID as SEED_PROVIDER,
)
from sentinel.discovery.seeds import (
    LoadedSeed,
    SeedDeployer,
    SeedFile,
    SeedSet,
    load_seeds,
)
from sentinel.discovery.service import DiscoveryService, Provenance
from sentinel.providers.catalog import load_provider_catalog, sync_providers
from sentinel.providers.evm import EvmRpc, open_evm_provider
from sentinel.providers.status import ProviderStatus, ProviderStatusService
from sentinel.research.campaigns import CampaignService
from sentinel.sandbox import build_sandbox_runner
from sentinel.secrets import EnvSecretProvider, SecretProvider, SecretStatus

from .conftest import TEST_PASSWORD, LoggedIn
from .fixture_chain import FixtureChain, Reply, word

pytestmark = pytest.mark.integration
SEPOLIA, MAINNET, OPTIMISM = 11155111, 1, 10
PAIR_CREATED = event_topic("PairCreated(address,address,address,uint256)")


# --- fixtures and helpers --------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def ready(factory: sessionmaker[Session], settings: Settings) -> sessionmaker[Session]:
    """Compliance registry + pinned chain metadata + provider config, as an operator would set them up."""
    with transaction(factory) as session:
        sync_registry(session, load_registry(settings.compliance_registry_path))
    with transaction(factory) as session:
        ChainService(session).import_chains(
            settings.chain_data_dir, settings.chains_enabled_path, usage_mode="commercial", actor_id=None
        )
    with transaction(factory) as session:
        sync_providers(session, load_provider_catalog(settings.providers_config_path))
    return factory


@pytest.fixture(scope="module")
def rules(settings: Settings) -> ConfidenceRules:
    return load_rules(settings.confidence_rules_path)


@pytest.fixture(scope="module")
def seeds(settings: Settings) -> SeedSet:
    return load_seeds(settings.seeds_dir)


@pytest.fixture
def chain_server() -> Iterator[Callable[..., FixtureChain]]:
    started: list[FixtureChain] = []

    def _start(chain_id: int, **kwargs: Any) -> FixtureChain:
        server = FixtureChain(chain_id, **kwargs).__enter__()
        started.append(server)
        return server

    yield _start
    for server in started:
        server.__exit__(None, None, None)


class SpySecrets:
    """Secret provider that records every lookup (to prove blocked providers never read their secret)."""

    name = "spy"

    def __init__(self, values: dict[str, str] | None = None) -> None:
        self.values = values or {}
        self.lookups: list[str] = []

    def get(self, ref: str) -> SecretStr | None:
        self.lookups.append(ref)
        value = self.values.get(ref)
        return SecretStr(value) if value is not None else None

    def describe(self) -> list[SecretStatus]:
        return []


def add_provider(
    factory: sessionmaker[Session],
    chain_id: int,
    *,
    component: str = "data:onchain-public-state",
    enabled: bool = True,
    daily_quota: int | None = None,
    max_log_range: int = 50,
) -> str:
    provider_id = f"fx_{uuid.uuid4().hex[:12]}"
    with transaction(factory) as session:
        ProviderRepository(session).upsert(
            {
                "id": provider_id, "adapter": "jsonrpc", "capabilities": ["rpc", "onchain_logs"],
                "chain_id": chain_id, "component_id": component, "enabled": enabled, "base_url": None,
                "url_secret_ref": f"{provider_id}_url", "secret_refs": [], "rate_limit_per_sec": 1000,
                "daily_quota": daily_quota, "timeout_ms": 5000, "max_response_bytes": 1024 * 1024,
                "retention_class": "no_store", "retention_hours": None, "priority": 1,
                "options": {"finality": "finalized", "max_log_range": max_log_range},
                "updated_at": datetime.now(UTC),
            }
        )  # fmt: skip
    return provider_id


def secrets_for(provider_id: str, server: FixtureChain) -> SecretProvider:
    return EnvSecretProvider({f"SENTINEL_SECRET__{provider_id.upper()}_URL": server.url})


def open_rpc(
    factory: sessionmaker[Session],
    settings: Settings,
    provider_id: str,
    secrets: SecretProvider,
    *,
    selectors: frozenset[bytes] = frozenset(),
    max_calls: int | None = None,
) -> EvmRpc:
    with transaction(factory) as session:
        row = ProviderRepository(session).get(provider_id)
        assert row is not None
        return open_evm_provider(session, factory, row, settings=settings, secrets=secrets, usage_mode="commercial",
                                 allowed_call_selectors=selectors, max_calls=max_calls)  # fmt: skip


def factory_watch(seeds: SeedSet, slug: str, chain_id: int) -> Watch:
    return next(w for w in watches_for(seeds.for_protocols([slug]), chain_id, {"factory"}))


def add_pair(server: FixtureChain, factory_address: bytes, block: int) -> bytes:
    pair = server.random_address()
    server.add_log(block, factory_address, [PAIR_CREATED, word(server.random_address()), word(server.random_address())],
                   word(pair) + word(1))  # fmt: skip
    return pair


def association_of(factory: sessionmaker[Session], chain_id: int, address: bytes) -> dict[str, Any]:
    with factory() as session:
        repo = DiscoveryRepository(session)
        contract = repo.contract_at(chain_id, address)
        assert contract is not None, f"no contract {to_checksum(address)}"
        rows = repo.associations_of_contract(contract.id)
        assert len(rows) == 1
        a = rows[0]
        return {"id": a.id, "confidence": a.confidence, "score": a.confidence_score, "review": a.review_status,
                "eligibility": a.research_eligibility, "evidence_type": a.evidence_type, "kind": contract.kind,
                "code_hash": contract.code_hash, "last_verified_at": a.last_verified_at}  # fmt: skip


def count(factory: sessionmaker[Session], sql: str, **params: Any) -> int:
    with factory() as session:
        value: int = session.execute(text(sql), params).scalar_one()
        return value


def user_id(factory: sessionmaker[Session], username: str) -> uuid.UUID:
    with factory() as session:
        value: uuid.UUID = session.execute(
            text("SELECT id FROM app_user WHERE username = :u"), {"u": username}
        ).scalar_one()
        return value


# --- chain registry ----------------------------------------------------------------------------------------------


def test_chain_import_is_idempotent_and_keeps_operator_choices(
    ready: sessionmaker[Session], settings: Settings
) -> None:
    with ready() as session:
        chains = ChainService(session).search()
        by_id = {c.id: c for c in chains}
        assert len(by_id) >= 18
        assert by_id[MAINNET].enabled and by_id[SEPOLIA].enabled and not by_id[OPTIMISM].enabled
        assert by_id[MAINNET].source_component_id == "data:ethereum-lists-chains"
        assert by_id[MAINNET].source_revision and by_id[MAINNET].metadata_synced_at is not None
        assert "rpc" not in by_id[MAINNET].extras
    with transaction(ready) as session:
        session.execute(text("UPDATE chain SET enabled = true WHERE id = 137"))
    with transaction(ready) as session:
        report = ChainService(session).import_chains(
            settings.chain_data_dir, settings.chains_enabled_path, usage_mode="commercial", actor_id=None
        )
    assert report.inserted == [] and len(report.refreshed) == 18
    with ready() as session:
        assert ChainService(session).get(137).enabled  # re-import never overwrites the operator's choice
    with transaction(ready) as session:
        session.execute(text("UPDATE chain SET enabled = false WHERE id = 137"))
    assert count(ready, "SELECT count(*) FROM audit_event WHERE action = 'chains.imported'") >= 2


def test_chain_import_requires_policy_clearance(ready: sessionmaker[Session], settings: Settings) -> None:
    with transaction(ready) as session:
        session.execute(text("UPDATE compliance_component SET commercial_status = 'PROHIBITED' "
                             "WHERE id = 'data:ethereum-lists-chains'"))  # fmt: skip
    try:
        with pytest.raises(SentinelError) as exc, transaction(ready) as session:
            ChainService(session).import_chains(
                settings.chain_data_dir, settings.chains_enabled_path, usage_mode="commercial", actor_id=None
            )
        assert exc.value.error_class is ErrorClass.POLICY_BLOCKED
    finally:
        with transaction(ready) as session:
            sync_registry(session, load_registry(settings.compliance_registry_path))


# --- seed discovery, provenance, duplicates ----------------------------------------------------------------------


def test_seed_discovery_records_candidates_with_provenance_once(
    ready: sessionmaker[Session], rules: ConfidenceRules, seeds: SeedSet
) -> None:
    expected = sum(len(d.contracts) for s in seeds.seeds for d in s.file.deployments)
    prov = Provenance(SEED_COMPONENT, SEED_PROVIDER, "commercial")
    with transaction(ready) as session:
        first = DiscoveryService(session, rules).run_seeds(seeds, chains=None, protocols=None, prov=prov)
    assert first.protocols == 3 and first.candidates_seen == expected
    assert first.new_observations + first.duplicates == expected
    factory_v2 = bytes.fromhex("5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f".lower())
    before = association_of(ready, MAINNET, factory_v2)
    with transaction(ready) as session:
        second = DiscoveryService(session, rules).run_seeds(seeds, chains=None, protocols=None, prov=prov)
    assert second.new_observations == 0 and second.duplicates == expected
    after = association_of(ready, MAINNET, factory_v2)
    assert after["last_verified_at"] > before["last_verified_at"]  # re-seen, not duplicated
    assert after["confidence"] == "HIGH" and after["review"] == "auto_accepted"
    assert after["eligibility"] == "ELIGIBLE" and after["evidence_type"] in ("official_docs", "official_registry")
    with ready() as session:
        repo = DiscoveryRepository(session)
        row = repo.candidate(after["id"])
        assert row is not None
        observations = repo.observations_supporting(row.association.protocol_id, row.association.contract_id)
        seed_obs = [o for o in observations if o.method == "seed"]
        assert len(seed_obs) == 1
        obs = seed_obs[0]
        assert obs.source_component_id == SEED_COMPONENT and obs.provider_id == SEED_PROVIDER
        assert obs.usage_mode == "commercial" and obs.chain_id == MAINNET
        assert obs.evidence["seed_file"] == "config/discovery/seeds/uniswap-v2.yaml"
        assert obs.evidence["seed_revision"] == seeds.revision
        assert all(c["url"].startswith("https://") for c in obs.evidence["citations"])
        assert row.protocol.canonical_slug == "uniswap-v2" and row.association.role == "factory"


def test_disabling_a_chain_changes_eligibility_and_back(ready: sessionmaker[Session], rules: ConfidenceRules) -> None:
    router = bytes.fromhex("eE567Fe1712Faf6149d80dA1E6934E354124CfE3".lower())  # Uniswap v2 Router02 on Sepolia
    with transaction(ready) as session:
        DiscoveryService(session, rules).run_seeds(
            load_seeds_cached(), chains=[SEPOLIA], protocols=["uniswap-v2"],
            prov=Provenance(SEED_COMPONENT, SEED_PROVIDER, "commercial"),
        )  # fmt: skip
    admin = _any_user(ready)
    try:
        with transaction(ready) as session:
            ChainService(session).set_enabled(SEPOLIA, False, by=admin, reason="test: pause Sepolia")
            DiscoveryService(session, rules).refresh_eligibility(SEPOLIA)
        assert association_of(ready, SEPOLIA, router)["eligibility"] == "CHAIN_DISABLED"
    finally:
        with transaction(ready) as session:
            ChainService(session).set_enabled(SEPOLIA, True, by=admin, reason="test: restore")
            DiscoveryService(session, rules).refresh_eligibility(SEPOLIA)
    assert association_of(ready, SEPOLIA, router)["eligibility"] == "ELIGIBLE"


_SEEDS: list[SeedSet] = []


def load_seeds_cached() -> SeedSet:
    if not _SEEDS:
        from sentinel.core.config import get_settings

        _SEEDS.append(load_seeds(get_settings().seeds_dir))
    return _SEEDS[0]


def _any_user(factory: sessionmaker[Session]) -> uuid.UUID:
    from sentinel.auth.service import AuthService

    name = f"sys_{uuid.uuid4().hex[:8]}"
    with transaction(factory) as session:
        from sentinel.core.config import get_settings

        AuthService(session, get_settings()).create_user(
            username=name, display_name=name, role="admin", password=TEST_PASSWORD, created_by=None
        )
    return user_id(factory, name)


# --- provider status and compliance enforcement -----------------------------------------------------------------


def test_provider_status_is_policy_first_and_never_reads_blocked_secrets(
    ready: sessionmaker[Session], settings: Settings, chain_server: Callable[..., FixtureChain]
) -> None:
    server = chain_server(OPTIMISM)
    licensed = add_provider(ready, OPTIMISM, component="api:licensed-rpc-endpoint")
    unconfigured = add_provider(ready, OPTIMISM)
    disabled = add_provider(ready, OPTIMISM, enabled=False)
    spy = SpySecrets({f"{licensed}_url": server.url})
    with ready() as session:
        service = ProviderStatusService(session, spy)
        rows = {r.id: r for r in ProviderRepository(session).search(chain_id=OPTIMISM)}
        assert service.state(rows[licensed], "rpc", "commercial").status is ProviderStatus.BLOCKED_TERMS_UNVERIFIED
        assert service.state(rows[licensed], "rpc", "evaluation").status is ProviderStatus.BLOCKED_TERMS_UNVERIFIED
        assert f"{licensed}_url" not in spy.lookups
        state = service.state(rows[unconfigured], "rpc", "commercial")
        assert state.status is ProviderStatus.NOT_CONFIGURED
        assert state.how_to_enable and f"SENTINEL_SECRET__{unconfigured.upper()}_URL" in state.how_to_enable
        assert service.state(rows[disabled], "rpc", "commercial").status is ProviderStatus.DISABLED_BY_OPERATOR
        catalog = {
            s.provider_id: s for s in ProviderStatusService(session, EnvSecretProvider({})).all_states("commercial")
        }
        assert catalog["defillama"].status is ProviderStatus.BLOCKED_REQUIRES_AGREEMENT
        assert catalog["rpc_ethereum_selfhosted"].status is ProviderStatus.NOT_CONFIGURED
        assert catalog["rpc_ethereum_licensed"].status is ProviderStatus.BLOCKED_TERMS_UNVERIFIED
        assert catalog["sentinel_seeds"].status is ProviderStatus.READY
    with pytest.raises(SentinelError) as exc:
        open_rpc(ready, settings, licensed, spy)
    assert exc.value.error_class is ErrorClass.POLICY_BLOCKED
    assert f"{licensed}_url" not in spy.lookups and server.methods == []
    denied_sql = (
        "SELECT count(*) FROM audit_event WHERE action = 'policy.denied' AND object_id = 'api:licensed-rpc-endpoint'"
    )
    assert count(ready, denied_sql) >= 1  # durable although open_rpc's transaction rolled back


def test_rate_limits_circuit_breaker_quota_and_chain_checks(
    ready: sessionmaker[Session], settings: Settings, chain_server: Callable[..., FixtureChain]
) -> None:
    server = chain_server(OPTIMISM)
    provider = add_provider(ready, OPTIMISM)
    secrets = secrets_for(provider, server)
    rpc = open_rpc(ready, settings, provider, secrets)
    rpc.verify_chain_id()
    server.faults = [Reply(429, b"", {"Retry-After": "3"}) for _ in range(5)]
    for _ in range(5):
        with pytest.raises(SentinelError) as limited:
            rpc.block_number()
        assert limited.value.error_class is ErrorClass.RATE_LIMITED and limited.value.retry_after_s == 3.0
    with ready() as session:
        row = ProviderRepository(session).get(provider)
        assert row is not None and row.consecutive_failures == 5 and row.circuit_open_until is not None
        assert ProviderStatusService(session, secrets).state(row, "rpc", "commercial").status is ProviderStatus.DEGRADED
    seen = len(server.methods)
    with pytest.raises(SentinelError) as open_circuit:
        rpc.block_number()
    assert open_circuit.value.error_class is ErrorClass.TRANSIENT and len(server.methods) == seen  # no request sent
    with transaction(ready) as session:
        session.execute(text("UPDATE provider_config SET circuit_open_until = now() - interval '1 second' "
                             "WHERE id = :p"), {"p": provider})  # fmt: skip
    assert rpc.block_number() == server.head  # recovered
    with ready() as session:
        row = ProviderRepository(session).get(provider)
        assert row is not None and row.consecutive_failures == 0 and row.last_health_status == "ok"
    assert count(ready, "SELECT count(*) FROM raw_response WHERE provider_id = :p AND artifact_id IS NULL",
                 p=provider) >= 7  # fmt: skip

    quota_provider = add_provider(ready, OPTIMISM, daily_quota=2)
    quota_rpc = open_rpc(ready, settings, quota_provider, secrets_for(quota_provider, server))
    quota_rpc.block_number()
    quota_rpc.block_number()
    with pytest.raises(SentinelError) as quota:
        quota_rpc.block_number()
    assert quota.value.error_class is ErrorClass.RATE_LIMITED and "quota" in quota.value.safe_message

    server.wrong_chain_id = 5
    with pytest.raises(SentinelError) as wrong_chain:
        rpc.verify_chain_id()
    assert wrong_chain.value.error_class is ErrorClass.PERMANENT


def test_redirects_are_refused_and_never_followed(
    ready: sessionmaker[Session], settings: Settings, chain_server: Callable[..., FixtureChain]
) -> None:
    server, elsewhere = chain_server(OPTIMISM), chain_server(OPTIMISM)
    provider = add_provider(ready, OPTIMISM)
    rpc = open_rpc(ready, settings, provider, secrets_for(provider, server))
    server.faults = [Reply(307, b"", {"Location": elsewhere.url})]
    with pytest.raises(SentinelError) as exc:
        rpc.block_number()
    assert exc.value.error_class is ErrorClass.INVALID_RESPONSE
    assert elsewhere.methods == []


# --- indexer: checkpoints, resume, duplicates, failure recovery, reorgs ----------------------------------------


def test_factory_indexing_checkpoints_resume_and_deduplicate(
    ready: sessionmaker[Session], settings: Settings, rules: ConfidenceRules, seeds: SeedSet,
    chain_server: Callable[..., FixtureChain],
) -> None:  # fmt: skip
    server = chain_server(SEPOLIA, head=120, finalized=100)
    watch = factory_watch(seeds, "uniswap-v2", SEPOLIA)
    pairs = [add_pair(server, watch.spec.raw, b) for b in (5, 17, 33, 48, 77, 99)]
    unfinalized = add_pair(server, watch.spec.raw, 110)
    provider = add_provider(ready, SEPOLIA)
    rpc = open_rpc(ready, settings, provider, secrets_for(provider, server))
    indexer = ChainIndexer(ready, rpc, rules, usage_mode="commercial", campaign_id=None, job_id=None, chunk_size=10)

    first = indexer.advance_factory(watch, start_block=0, max_blocks=40)
    assert (first.from_block, first.to_block, first.new_observations) == (0, 39, 3)
    second = indexer.advance_factory(watch, start_block=0, max_blocks=1000)
    assert (second.from_block, second.to_block, second.new_observations) == (40, 100, 3)
    assert second.note == "caught up with the finalized block"
    with ready() as session:
        cursor = next(c for c in IndexerRepository(session).cursors(SEPOLIA) if c.provider_id == provider)
        assert cursor.last_block == 100 and cursor.last_block_hash == server.block_hash(100)
        assert cursor.status == "active" and 1 <= len(cursor.checkpoints) <= 32
        assert cursor.checkpoints[-1] == {"block": 100, "hash": server.block_hash(100).hex()}
        assert DiscoveryRepository(session).contract_at(SEPOLIA, unfinalized) is None  # beyond finality
    expected_type = "official_factory" if watch.official() else "seed"
    for pair in pairs:
        candidate = association_of(ready, SEPOLIA, pair)
        assert candidate["evidence_type"] == expected_type
    obs_sql = "SELECT count(*) FROM discovery_observation WHERE provider_id = :p AND method = 'factory'"
    assert count(ready, obs_sql, p=provider) == 6

    with transaction(ready) as session:  # force a full re-read of the same range
        session.execute(text("UPDATE indexer_cursor SET last_block = -1, last_block_hash = NULL, "
                             "checkpoints = '[]' WHERE provider_id = :p"), {"p": provider})  # fmt: skip
    again = indexer.advance_factory(watch, start_block=0, max_blocks=1000)
    assert again.candidates_seen == 6 and again.new_observations == 0
    assert count(ready, obs_sql, p=provider) == 6

    with ready() as session:
        obs = session.execute(text(
            "SELECT o.evidence, o.block_hash, o.tx_hash, o.log_index, o.source_component_id, o.raw_response_id, "
            "r.status_code, r.artifact_id FROM discovery_observation o JOIN raw_response r ON r.id = o.raw_response_id "
            "WHERE o.provider_id = :p AND o.block_number = 17"), {"p": provider}).one()  # fmt: skip
        assert obs.evidence["block_number"] == 17 and obs.block_hash == server.block_hash(17)
        assert obs.evidence["tx_hash"] == "0x" + obs.tx_hash.hex() and obs.log_index == 0
        assert obs.source_component_id == "data:onchain-public-state"
        assert obs.status_code == 200 and obs.artifact_id is None  # metadata only, no stored body


def test_indexer_resumes_from_the_last_committed_chunk_after_a_provider_failure(
    ready: sessionmaker[Session], settings: Settings, rules: ConfidenceRules, seeds: SeedSet,
    chain_server: Callable[..., FixtureChain],
) -> None:  # fmt: skip
    server = chain_server(SEPOLIA, head=60)
    watch = factory_watch(seeds, "uniswap-v2", SEPOLIA)
    for block in (3, 25, 45):
        add_pair(server, watch.spec.raw, block)
    provider = add_provider(ready, SEPOLIA)
    rpc = open_rpc(ready, settings, provider, secrets_for(provider, server))
    indexer = ChainIndexer(ready, rpc, rules, usage_mode="commercial", campaign_id=None, job_id=None, chunk_size=10)
    # requests: finalized(1); chunk 0-9: block, logs, block (2-4); chunk 10-19: reorg check, block, logs (5-7)
    server.fail_request(7, Reply(503, b"maintenance"))
    with pytest.raises(SentinelError) as exc:
        indexer.advance_factory(watch, start_block=0, max_blocks=1000)
    assert exc.value.error_class is ErrorClass.TRANSIENT
    with ready() as session:
        cursor = next(c for c in IndexerRepository(session).cursors(SEPOLIA) if c.provider_id == provider)
        assert cursor.last_block == 9  # the first chunk stayed committed
    resumed = indexer.advance_factory(watch, start_block=0, max_blocks=1000)
    assert (resumed.from_block, resumed.to_block) == (10, 60)
    assert count(ready, "SELECT count(*) FROM discovery_observation WHERE provider_id = :p", p=provider) == 3


def test_archive_refusals_are_transient_and_unservable_blocks_become_a_recorded_gap(
    ready: sessionmaker[Session], settings: Settings, rules: ConfidenceRules, seeds: SeedSet,
    chain_server: Callable[..., FixtureChain],
) -> None:  # fmt: skip
    """Behaviour observed live on PublicNode (2026-12-15), replayed against the fixture chain."""
    server = chain_server(SEPOLIA, head=100)
    watch = factory_watch(seeds, "uniswap-v2", SEPOLIA)
    for block in (5, 80):
        add_pair(server, watch.spec.raw, block)
    provider = add_provider(ready, SEPOLIA)
    rpc = open_rpc(ready, settings, provider, secrets_for(provider, server))
    rpc.max_log_age = 40
    indexer = ChainIndexer(ready, rpc, rules, usage_mode="commercial", campaign_id=None, job_id=None, chunk_size=50)
    refusal = b'{"jsonrpc":"2.0","error":{"code":-32701,"message":"Archive requests require a personal token"},"id":1}'
    server.fail_request(3, Reply(403, refusal))  # finalized, block, logs
    with pytest.raises(SentinelError) as exc:
        indexer.advance_factory(watch, start_block=0, max_blocks=1000)
    assert exc.value.error_class is ErrorClass.TRANSIENT and "Archive requests" in exc.value.safe_message
    assert server.url not in exc.value.safe_message
    progress = indexer.advance_factory(watch, start_block=0, max_blocks=1000)
    assert progress.skipped_blocks == [{"from": 0, "to": 59}]  # never requested, reported as a gap
    assert (progress.from_block, progress.to_block, progress.new_observations) == (60, 100, 1)
    server.fail_request(1, Reply(403, b'{"error":{"message":"forbidden"}}'))
    with pytest.raises(SentinelError) as exc:
        rpc.block_number()
    assert exc.value.error_class is ErrorClass.AUTH_FAILED  # other refusals keep their meaning


def test_reorg_rewinds_to_a_canonical_checkpoint_and_retracts_orphaned_discoveries(
    ready: sessionmaker[Session], settings: Settings, rules: ConfidenceRules, seeds: SeedSet,
    chain_server: Callable[..., FixtureChain],
) -> None:  # fmt: skip
    server = chain_server(SEPOLIA, head=100)
    watch = factory_watch(seeds, "uniswap-v2", SEPOLIA)
    kept = add_pair(server, watch.spec.raw, 12)
    orphaned = add_pair(server, watch.spec.raw, 58)
    provider = add_provider(ready, SEPOLIA)
    rpc = open_rpc(ready, settings, provider, secrets_for(provider, server))
    indexer = ChainIndexer(ready, rpc, rules, usage_mode="commercial", campaign_id=None, job_id=None, chunk_size=10)
    indexer.advance_factory(watch, start_block=0, max_blocks=60)  # indexes 0..59
    assert association_of(ready, SEPOLIA, orphaned)["confidence"] in ("HIGH", "MEDIUM")

    server.reorg(55)  # blocks 55.. replaced; the log at 58 disappears
    replacement = add_pair(server, watch.spec.raw, 57)
    progress = indexer.advance_factory(watch, start_block=0, max_blocks=1000)
    assert progress.reorgs == [{"detected_at_block": 59, "rewound_to": 49, "retracted": 1}]
    assert progress.to_block == 100

    gone = association_of(ready, SEPOLIA, orphaned)
    assert (gone["confidence"], gone["score"], gone["eligibility"]) == ("LOW", 0, "INSUFFICIENT_EVIDENCE")
    assert association_of(ready, SEPOLIA, replacement)["confidence"] in ("HIGH", "MEDIUM")
    assert association_of(ready, SEPOLIA, kept)["confidence"] in ("HIGH", "MEDIUM")
    with ready() as session:
        retraction = session.execute(text(
            "SELECT r.claim, o.block_number FROM discovery_observation r JOIN discovery_observation o "
            "ON o.id::text = r.claim->>'retracts' WHERE r.method = 'reorg_retraction' AND r.provider_id = :p"),
            {"p": provider}).one()  # fmt: skip
        assert retraction.block_number == 58 and "reorganisation" in retraction.claim["reason"]
    assert indexer.advance_factory(watch, start_block=0, max_blocks=1000).reorgs == []  # stable afterwards


def test_reorg_deeper_than_the_checkpoints_stops_the_cursor_for_an_operator(
    ready: sessionmaker[Session], settings: Settings, rules: ConfidenceRules, seeds: SeedSet,
    chain_server: Callable[..., FixtureChain],
) -> None:  # fmt: skip
    server = chain_server(SEPOLIA, head=100)
    watch = factory_watch(seeds, "uniswap-v2", SEPOLIA)
    provider = add_provider(ready, SEPOLIA)
    rpc = open_rpc(ready, settings, provider, secrets_for(provider, server))
    indexer = ChainIndexer(ready, rpc, rules, usage_mode="commercial", campaign_id=None, job_id=None, chunk_size=2)
    indexer.advance_factory(watch, start_block=0, max_blocks=100)
    server.reorg(10)  # every stored checkpoint (the newest 32) is now orphaned
    progress = indexer.advance_factory(watch, start_block=0, max_blocks=100)
    assert progress.status == "error" and "operator action required" in (progress.note or "")
    with ready() as session:
        cursor = next(c for c in IndexerRepository(session).cursors(SEPOLIA) if c.provider_id == provider)
        assert cursor.status == "error" and cursor.last_block == 99  # persisted, not rolled back
    calls = len(server.methods)
    assert indexer.advance_factory(watch, start_block=0, max_blocks=100).status == "error"
    assert len(server.methods) == calls + 1  # only the finalized-block read; no indexing on an errored cursor


def test_registry_reads_and_code_checks(
    ready: sessionmaker[Session], settings: Settings, rules: ConfidenceRules, seeds: SeedSet,
    chain_server: Callable[..., FixtureChain],
) -> None:  # fmt: skip
    server = chain_server(MAINNET, head=500, finalized=480)
    registry = next(w for w in watches_for(seeds.seeds, MAINNET, {"registry"}))
    new_provider = server.random_address()
    known = bytes.fromhex("2f39d218133AFaB8F2B819B1066c7E434Ad94E9e".lower())  # seeded Aave v3 PAP
    array = word(32) + word(2) + word(known) + word(new_provider)
    server.calls[(registry.spec.raw, selector("getAddressesProvidersList()"))] = array
    provider = add_provider(ready, MAINNET)
    rpc = open_rpc(ready, settings, provider, secrets_for(provider, server), selectors=seeds.view_selectors())
    indexer = ChainIndexer(ready, rpc, rules, usage_mode="commercial", campaign_id=None, job_id=None)
    progress = indexer.read_registry(registry)
    assert (progress.candidates_seen, progress.to_block) == (2, 480)
    listed = association_of(ready, MAINNET, new_provider)
    assert listed["evidence_type"] == ("official_registry" if registry.official() else "seed")
    assert listed["score"] >= 55
    assert association_of(ready, MAINNET, known)["score"] >= 85  # seed + registry corroborate
    assert indexer.read_registry(registry).new_observations == 0  # same block, same answer: no duplicate

    # code checks on chain 10 (disabled, so these synthetic rows never look eligible)
    op_server = chain_server(OPTIMISM, head=50)
    with_code, without_code = op_server.random_address(), op_server.random_address()
    op_server.code[with_code] = b"\x60\x80\x60\x40"
    admin = _any_user(ready)
    with transaction(ready) as session:
        service = DiscoveryService(session, rules)
        for address in (with_code, without_code):
            service.operator_target(
                chain_id=OPTIMISM, address=to_checksum(address), protocol_slug="fixture-code-check",
                protocol_name="Fixture code check", role="pool", evidence_url="https://example.org/fixture",
                note="synthetic test data", usage_mode="commercial", by=admin,
            )  # fmt: skip
    op_provider = add_provider(ready, OPTIMISM)
    op_rpc = open_rpc(ready, settings, op_provider, secrets_for(op_provider, op_server))
    checked = ChainIndexer(ready, op_rpc, rules, usage_mode="commercial", campaign_id=None, job_id=None).check_code(500)
    assert checked >= 2
    present, absent = association_of(ready, OPTIMISM, with_code), association_of(ready, OPTIMISM, without_code)
    assert present["kind"] == "contract" and present["code_hash"] == keccak256(b"\x60\x80\x60\x40")
    assert absent["kind"] == "not_deployed" and absent["confidence"] == "CONFLICT" and absent["review"] == "conflict"


def test_deployer_watch_finds_contract_creations(
    ready: sessionmaker[Session], settings: Settings, rules: ConfidenceRules, chain_server: Callable[..., FixtureChain]
) -> None:
    server = chain_server(SEPOLIA, head=30)
    deployer = server.random_address()
    seed = SeedFile.model_validate({
        "schema_version": 1,
        "protocol": {"slug": "fixture-deployer", "name": "Fixture deployer protocol"},
        "evidence": {"doc": {"kind": "seed", "url": "https://example.org/fixture", "checked_at": "2026-12-15"}},
        "deployments": [{"chain_id": SEPOLIA, "deployers": [{"address": to_checksum(deployer), "evidence": ["doc"]}]}],
    })  # fmt: skip
    watch = Watch("deployer", LoadedSeed("tests/fixture", seed), seed.deployments[0].deployers[0])
    assert isinstance(watch.spec, SeedDeployer)
    created = server.add_deployment(7, deployer)
    server.add_deployment(9, server.random_address())  # someone else's deployment is ignored
    provider = add_provider(ready, SEPOLIA)
    rpc = open_rpc(ready, settings, provider, secrets_for(provider, server))
    progress = ChainIndexer(ready, rpc, rules, usage_mode="commercial", campaign_id=None, job_id=None).advance_deployer(
        watch, start_block=0, max_blocks=50
    )
    assert progress.candidates_seen == 1
    found = association_of(ready, SEPOLIA, created)
    assert found["evidence_type"] == "deployer_match" and found["eligibility"] == "NEEDS_REVIEW"


# --- campaigns ------------------------------------------------------------------------------------------------------


def campaign_body(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "name": f"test campaign {uuid.uuid4().hex[:6]}",
        "chains": [MAINNET],
        "discovery_methods": ["seed"],
        "cadence_minutes": 60,
    }
    body.update(overrides)
    return body


@pytest.fixture
def quiet_campaigns(ready: sessionmaker[Session]) -> Iterator[None]:
    """Leave no active campaign or queued cycle behind for later tests or workers."""
    yield
    with transaction(ready) as session:
        session.execute(text("UPDATE campaign SET status = 'paused' WHERE status = 'active'"))
        session.execute(text(
            "UPDATE procrastinate_jobs SET status = 'cancelled' WHERE status = 'todo' AND args->>'job_id' IN "
            "(SELECT id::text FROM job WHERE campaign_id IS NOT NULL AND state = 'QUEUED')"))  # fmt: skip
        session.execute(text("UPDATE job SET state = 'CANCELLED', finished_at = now() "
                             "WHERE campaign_id IS NOT NULL AND state = 'QUEUED'"))  # fmt: skip


def test_campaign_approval_workflow_and_permissions(
    ready: sessionmaker[Session], login: Callable[[str], LoggedIn], quiet_campaigns: None
) -> None:
    viewer = login("viewer")
    assert viewer.post("/api/v1/campaigns", json=campaign_body()).status_code == 403
    analyst = login("analyst")
    assert analyst.post("/api/v1/campaigns", json=campaign_body(chains=[424242])).status_code == 422
    created = analyst.post("/api/v1/campaigns", json=campaign_body())
    assert created.status_code == 201, created.text
    campaign = created.json()
    assert campaign["status"] == "pending_approval" and campaign["policy_revision"] == 1
    cid = campaign["id"]
    soon = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    decision = {"decision": "approved", "valid_until": soon, "reason": "standing seed campaign"}
    assert analyst.post(f"/api/v1/campaigns/{cid}/approvals", json=decision).status_code == 403
    assert analyst.post(f"/api/v1/campaigns/{cid}/runs").status_code == 403  # not approved yet

    lead = login("lead")
    too_long = {**decision, "valid_until": (datetime.now(UTC) + timedelta(days=200)).isoformat()}
    assert lead.post(f"/api/v1/campaigns/{cid}/approvals", json=too_long).status_code == 422
    approved = lead.post(f"/api/v1/campaigns/{cid}/approvals", json=decision)
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "active" and approved.json()["next_run_at"] is not None

    own = lead.post("/api/v1/campaigns", json=campaign_body()).json()
    self_approval = lead.post(f"/api/v1/campaigns/{own['id']}/approvals", json=decision)
    assert self_approval.status_code == 403 and "separation of duties" in self_approval.text

    analyst = login("analyst")
    run = analyst.post(f"/api/v1/campaigns/{cid}/runs")
    assert run.status_code == 201 and run.json()["job_type"] == "campaign.cycle"
    assert run.json()["campaign_id"] == cid and run.json()["state"] == "QUEUED"

    edited = analyst.client.put(f"/api/v1/campaigns/{cid}", json=campaign_body(name="edited name"),
                                headers={"X-CSRF-Token": analyst.csrf})  # fmt: skip
    assert edited.status_code == 200
    assert (edited.json()["status"], edited.json()["policy_revision"]) == ("pending_approval", 2)
    blocked = analyst.post(f"/api/v1/campaigns/{cid}/runs")
    assert blocked.status_code == 403 and blocked.json()["error_class"] == "POLICY_BLOCKED"
    jobs = analyst.client.get(f"/api/v1/campaigns/{cid}/jobs").json()
    assert [j["job_type"] for j in jobs] == ["campaign.cycle"]


def test_scheduler_runs_due_campaigns_within_budget_and_expires_them(
    ready: sessionmaker[Session], settings: Settings, login: Callable[[str], LoggedIn], queue_app: Any,
    quiet_campaigns: None,
) -> None:  # fmt: skip
    analyst = login("analyst")
    body = campaign_body(budgets={"max_jobs_per_day": 1}, cadence_minutes=5)
    cid = analyst.post("/api/v1/campaigns", json=body).json()["id"]
    lead = login("lead")  # the test client holds one session at a time
    valid_until = datetime.now(UTC) + timedelta(days=1)
    decision = {"decision": "approved", "valid_until": valid_until.isoformat(), "reason": "scheduler test"}
    assert lead.post(f"/api/v1/campaigns/{cid}/approvals", json=decision).status_code == 200
    sandbox = build_sandbox_runner(settings)
    now = datetime.now(UTC) + timedelta(seconds=1)
    with transaction(ready) as session:
        first = CampaignService(session).tick(queue_app=queue_app, sandbox=sandbox, now=now)
    assert cid in first.submitted
    with transaction(ready) as session:
        repeat = CampaignService(session).tick(queue_app=queue_app, sandbox=sandbox, now=now)
    assert cid not in repeat.submitted  # next run moved one cadence ahead
    later = now + timedelta(minutes=6)
    with transaction(ready) as session:
        over_budget = CampaignService(session).tick(queue_app=queue_app, sandbox=sandbox, now=later)
    assert cid in over_budget.budget_blocked and cid not in over_budget.submitted
    with transaction(ready) as session:
        expired = CampaignService(session).tick(queue_app=queue_app, sandbox=sandbox, now=valid_until + timedelta(1))
    assert cid in expired.expired
    assert lead.client.get(f"/api/v1/campaigns/{cid}").json()["status"] == "expired"
    assert count(ready, "SELECT count(*) FROM job WHERE campaign_id = :c", c=cid) == 1


# --- API: chains, providers, discovery, operator input ----------------------------------------------------------


def test_chain_and_provider_endpoints_report_real_status(
    ready: sessionmaker[Session], login: Callable[[str], LoggedIn]
) -> None:
    viewer = login("viewer")
    chains = {c["chain"]["id"]: c for c in viewer.client.get("/api/v1/chains").json()}
    mainnet = chains[MAINNET]
    assert mainnet["chain"]["enabled"] and mainnet["data_availability"] == "NOT_CONFIGURED"
    assert mainnet["discovery_status"] == "SEED_ONLY"
    assert mainnet["onchain_access"].startswith("NO_ONCHAIN_ACCESS (personal_non_commercial_research)")
    assert chains[OPTIMISM]["discovery_status"] == "DISABLED"
    assert viewer.client.patch(f"/api/v1/chains/{OPTIMISM}", json={"enabled": True, "reason": "try"},
                               headers={"X-CSRF-Token": viewer.csrf}).status_code == 403  # fmt: skip
    providers = viewer.client.get("/api/v1/providers").json()
    by_id = {p["provider_id"]: p for p in providers}
    assert by_id["defillama"]["status"] == "READY"  # personal non-commercial research mode (ADR-036)
    assert by_id["rpc_sepolia_selfhosted"]["status"] == "NOT_CONFIGURED"
    assert "http" not in str(by_id["rpc_sepolia_selfhosted"])
    assert viewer.post("/api/v1/providers/rpc_sepolia_selfhosted/health-checks").status_code == 403
    summary = viewer.client.get("/api/v1/discovery/summary").json()
    assert summary["live_onchain_discovery"] is False and "no on-chain data has been read" in summary["note"]

    admin = login("admin")
    patched = admin.client.patch(f"/api/v1/chains/{OPTIMISM}", json={"enabled": True, "reason": "test enable"},
                                 headers={"X-CSRF-Token": admin.csrf})  # fmt: skip
    assert patched.status_code == 200 and patched.json()["enabled"] is True
    admin.client.patch(f"/api/v1/chains/{OPTIMISM}", json={"enabled": False, "reason": "test restore"},
                       headers={"X-CSRF-Token": admin.csrf})  # fmt: skip
    imported = admin.post("/api/v1/chains/import")
    assert imported.status_code == 200 and len(imported.json()["refreshed"]) == 18
    health = admin.post("/api/v1/providers/rpc_sepolia_selfhosted/health-checks")
    assert health.status_code == 201 and health.json()["job_type"] == "provider.health_check"
    with transaction(ready) as session:  # not run here; do not leave it for later workers
        session.execute(text("UPDATE procrastinate_jobs SET status = 'cancelled' WHERE args->>'job_id' = :j"),
                        {"j": health.json()["id"]})  # fmt: skip
        session.execute(text("UPDATE job SET state = 'CANCELLED' WHERE id = :j"), {"j": health.json()["id"]})


def test_operator_targets_review_and_candidate_queries(
    ready: sessionmaker[Session], login: Callable[[str], LoggedIn]
) -> None:
    viewer = login("viewer")
    target: dict[str, Any] = {
        "chain_id": MAINNET, "address": to_checksum(uuid.uuid4().bytes + b"\x01\x02\x03\x04"),
        "protocol_slug": "fixture-operator", "protocol_name": "Fixture operator protocol", "role": "vault",
        "evidence_url": "https://example.org/announcement", "note": "synthetic test target",
    }  # fmt: skip
    assert viewer.post("/api/v1/discovery/targets", json=target).status_code == 403
    analyst = login("analyst")
    bad = analyst.post("/api/v1/discovery/targets", json={**target, "address": target["address"].swapcase()})
    assert bad.status_code == 422
    created = analyst.post("/api/v1/discovery/targets", json=target)
    assert created.status_code == 201, created.text
    candidate = created.json()
    assert candidate["evidence_type"] == "operator_assertion" and candidate["confidence"] == "MEDIUM"
    assert candidate["research_eligibility"] == "NEEDS_REVIEW" and candidate["discovery_method"] == "operator_target"
    again = analyst.post("/api/v1/discovery/targets", json=target)
    assert again.status_code == 201 and again.json()["id"] == candidate["id"]  # deduplicated

    detail = analyst.client.get(f"/api/v1/discovery/candidates/{candidate['id']}").json()
    assert len(detail["provenance"]) == 1
    provenance = detail["provenance"][0]
    assert provenance["evidence"]["url"] == "https://example.org/announcement"
    assert provenance["source_component_id"] == "data:operator-discovery-input"

    review = analyst.post(f"/api/v1/discovery/candidates/{candidate['id']}/review",
                          json={"decision": "confirmed", "reason": "verified against the announcement"})  # fmt: skip
    assert review.status_code == 200 and review.json()["research_eligibility"] == "ELIGIBLE"
    listed = analyst.client.get("/api/v1/discovery/candidates", params={"chain_id": MAINNET, "limit": 200}).json()
    assert all(item["chain_id"] == MAINNET for item in listed["items"])
    high = analyst.client.get("/api/v1/discovery/candidates", params={"confidence": "HIGH"}).json()["items"]
    assert all(item["confidence"] == "HIGH" for item in high)

    protocol = analyst.post("/api/v1/protocols", json={
        "slug": "fixture-submitted", "name": "Fixture submitted protocol", "evidence_url": "https://example.org/p",
    })  # fmt: skip
    assert protocol.status_code == 201
    shown = analyst.client.get(f"/api/v1/protocols/{protocol.json()['id']}").json()
    assert shown["evidence"][0]["method"] == "operator_target"
    observations = analyst.client.get("/api/v1/discovery/observations", params={"method": "operator_target"}).json()
    assert observations["items"]
