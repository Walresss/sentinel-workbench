"""DefiLlama listing discovery on PostgreSQL with a synthetic transport (ADR-036).

These tests prove policy gating per usage mode, minimal retention (no TVL, no raw bodies), attribution, evidence
classes, deduplication and health checks. They use synthetic data (tests/llama_fixture.py), not DefiLlama data;
the live API is exercised only by tests/live/test_live_defillama.py.
"""

from __future__ import annotations

import json
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from sentinel.chains.service import ChainService
from sentinel.compliance.policy import PolicyEngine, UsageMode
from sentinel.compliance.registry import load_registry, sync_registry
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.repositories import DiscoveryRepository
from sentinel.db.session import transaction
from sentinel.jobs.discovery import ListingInput, run_health_check, run_listing_sync
from sentinel.providers.catalog import load_provider_catalog, sync_providers
from sentinel.secrets import EnvSecretProvider

from .llama_fixture import FakeLlama

pytestmark = pytest.mark.integration
COMPONENT = "api:defillama-public"
PERSONAL: UsageMode = "personal_non_commercial_research"


@pytest.fixture(scope="module")
def ready(factory: sessionmaker[Session], settings: Settings) -> sessionmaker[Session]:
    with transaction(factory) as session:
        sync_registry(session, load_registry(settings.compliance_registry_path))
    with transaction(factory) as session:
        ChainService(session).import_chains(
            settings.chain_data_dir, settings.chains_enabled_path, usage_mode=PERSONAL, actor_id=None
        )
    with transaction(factory) as session:
        sync_providers(session, load_provider_catalog(settings.providers_config_path))
    return factory


def _enabled_chain_ids(factory: sessionmaker[Session]) -> set[int]:
    with factory() as session:
        return set(session.execute(text("SELECT id FROM chain WHERE enabled")).scalars())


def test_terms_are_enforced_per_usage_mode(ready: sessionmaker[Session], settings: Settings) -> None:
    with ready() as session:
        policy = PolicyEngine(session)
        assert policy.evaluate(COMPONENT, PERSONAL, "fetch").allowed
        assert policy.evaluate(COMPONENT, PERSONAL, "store").obligations["minimal_retention"]
        assert not policy.evaluate(COMPONENT, PERSONAL, "export").allowed  # no republication
        assert not policy.evaluate(COMPONENT, PERSONAL, "ai_processing").allowed  # not forwarded to model providers
        assert not policy.evaluate(COMPONENT, "commercial", "fetch").allowed  # needs written consent
        assert not policy.evaluate(COMPONENT, "evaluation", "fetch").allowed
        # components without personal terms are held to their commercial status (no relaxation is assumed)
        assert not policy.evaluate("api:blockscout-universal", PERSONAL, "fetch").allowed
        # Etherscan and CoinGecko allow private, non-commercial use; anything else needs a paid plan (ADR-047)
        for component_id in ("api:etherscan-v2", "api:coingecko"):
            assert policy.evaluate(component_id, PERSONAL, "fetch").allowed
            assert not policy.evaluate(component_id, "commercial", "fetch").allowed
        # addresses out of the adapters may be used, the adapters' code may not
        assert policy.evaluate("data:defillama-adapter-addresses", PERSONAL, "store").allowed
        assert not policy.evaluate("code:defillama-adapters", PERSONAL, "fetch").allowed

    before = _audit_denials(ready)
    with pytest.raises(SentinelError) as exc:
        run_listing_sync(ready, ListingInput(), settings=settings, usage_mode="commercial", transport=FakeLlama())
    assert exc.value.error_class is ErrorClass.POLICY_BLOCKED
    assert _audit_denials(ready) == before + 1  # durable even though the caller's transaction rolled back


def _audit_denials(factory: sessionmaker[Session]) -> int:
    with factory() as session:
        return int(session.execute(text(
            "SELECT count(*) FROM audit_event WHERE action = 'policy.denied' AND object_id = :c"), {"c": COMPONENT}
        ).scalar_one())  # fmt: skip


def test_listing_discovery_records_minimal_attributed_third_party_candidates(
    ready: sessionmaker[Session], settings: Settings
) -> None:
    tag = uuid.uuid4().hex[:8]
    fake = FakeLlama(tag=tag)
    report = run_listing_sync(ready, ListingInput(min_tvl_usd=1_000_000), settings=settings, usage_mode=PERSONAL,
                              transport=fake)  # fmt: skip
    enabled = _enabled_chain_ids(ready)
    recorded = {r["slug"]: r["chain_ids"] for r in report.recorded}
    assert f"syn-lend-{tag}" in recorded and f"syn-small-{tag}" not in recorded and f"syn-cex-{tag}" not in recorded
    assert set(recorded[f"syn-lend-{tag}"]) <= enabled and 1 in recorded[f"syn-lend-{tag}"]
    assert fake.urls == ["https://api.llama.fi/v2/chains", "https://api.llama.fi/protocols"]

    with ready() as session:
        repo = DiscoveryRepository(session)
        protocol = repo.protocol_by_slug(f"syn-lend-{tag}")
        assert protocol is not None and protocol.category == "Lending"
        assert protocol.confidence == "LOW"  # a third-party listing alone never reaches MEDIUM
        observations = repo.observations_of_protocol(protocol.id)
        assert {o.subject_type for o in observations} == {"protocol", "protocol_chain"}
        for obs in observations:
            assert obs.evidence_class == "third_party_metadata" and obs.method == "provider_listing"
            assert obs.source_component_id == COMPONENT and obs.provider_id == "defillama"
            assert obs.usage_mode == PERSONAL
            assert "DefiLlama" in obs.evidence["attribution"] and obs.evidence["verification"].startswith("unverified")
            stored = json.dumps(obs.claim) + json.dumps(obs.evidence)
            assert "500000000" not in stored and "tvl" not in json.dumps(obs.claim).lower()  # TVL never stored
        assert not repo.associations_of_protocol(protocol.id)  # listings never create contract associations
        raw = session.execute(text(
            "SELECT count(*), count(artifact_id) FROM raw_response WHERE component_id = :c"), {"c": COMPONENT}
        ).one()  # fmt: skip
        assert raw[0] >= 2 and raw[1] == 0  # call metadata only; bodies are never stored

    again = run_listing_sync(ready, ListingInput(min_tvl_usd=1_000_000), settings=settings, usage_mode=PERSONAL,
                             transport=FakeLlama(tag=tag))  # fmt: skip
    assert again.new_observations == 0 and again.duplicates >= report.new_observations


def test_health_check_contacts_only_the_free_host(ready: sessionmaker[Session], settings: Settings) -> None:
    fake = FakeLlama()
    result = run_health_check(ready, "defillama", settings=settings, secrets=EnvSecretProvider({}),
                              usage_mode=PERSONAL, transport=None, get_transport=fake)  # fmt: skip
    assert result["contacted"] is True and result["status"] == "READY" and result["chains_listed"] == 4
    assert fake.urls == ["https://api.llama.fi/v2/chains"]
    blocked = run_health_check(ready, "defillama", settings=settings, secrets=EnvSecretProvider({}),
                               usage_mode="commercial", transport=None, get_transport=fake)  # fmt: skip
    assert blocked["contacted"] is False and blocked["status"] == "BLOCKED_REQUIRES_AGREEMENT"
    assert len(fake.urls) == 1


def test_publicnode_rpc_is_cleared_for_personal_use_and_the_operator_switch_is_honoured(
    ready: sessionmaker[Session],
) -> None:
    from sentinel.db.repositories import ProviderRepository
    from sentinel.providers.status import ProviderStatus, ProviderStatusService

    with ready() as session:
        assert PolicyEngine(session).evaluate("api:publicnode-rpc", PERSONAL, "fetch").allowed
        assert not PolicyEngine(session).evaluate("api:publicnode-rpc", "commercial", "fetch").allowed
        row = ProviderRepository(session).get("rpc_ethereum_publicnode")
        assert row is not None and not row.enabled
        state = ProviderStatusService(session, EnvSecretProvider({})).state(row, "rpc", PERSONAL)
        assert state.status is ProviderStatus.DISABLED_BY_OPERATOR  # no live on-chain access until enabled
