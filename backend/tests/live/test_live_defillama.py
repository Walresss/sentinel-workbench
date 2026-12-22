"""LIVE DefiLlama tests — opt-in only (SENTINEL_LIVE_DEFILLAMA=1).

They call the real free public API (https://api.llama.fi) read-only, under the personal non-commercial terms
(ADR-036), with the adapter's own throttle (1 request / 5 s): 6 requests in total. Assertions are structural; the
data itself is not stored by the tests beyond what the adapter retains (identifiers of at most 5 candidates in the
throw-away test database). Skipped tests must never be reported as live validation.
"""

from __future__ import annotations

import os
import uuid
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from sentinel.chains.service import ChainService
from sentinel.compliance.policy import UsageMode
from sentinel.compliance.registry import load_registry, sync_registry
from sentinel.core.config import Settings
from sentinel.db.session import transaction
from sentinel.jobs.discovery import ListingInput, run_health_check, run_listing_sync
from sentinel.providers.catalog import load_provider_catalog, sync_providers
from sentinel.providers.defillama import DefiLlamaClient
from sentinel.secrets import EnvSecretProvider

PERSONAL: UsageMode = "personal_non_commercial_research"
pytestmark = [
    pytest.mark.live,
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("SENTINEL_LIVE_DEFILLAMA") != "1", reason="set SENTINEL_LIVE_DEFILLAMA=1"),
]


class Ledger:
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    def before_call(self, provider_id: str) -> None:
        return None

    def record(self, provider_id: str, **kw: Any) -> uuid.UUID | None:
        self.records.append({"method": kw["method"], "status": kw["status"], "size": len(kw["body"])})
        return None


def test_live_endpoints_parse(settings: Settings) -> None:
    ledger = Ledger()
    client = DefiLlamaClient(
        provider_id="defillama", base_url="https://api.llama.fi", accounting=ledger, timeout_s=60,
        max_response_bytes=50_331_648, rate_limit_per_sec=0.2, user_agent=settings.rpc_user_agent,
    )  # fmt: skip
    chains = client.chains()
    assert any(c.chain_id == 1 for c in chains), "Ethereum (chainId 1) not in /v2/chains"
    protocols = client.protocols()
    assert len(protocols) > 100
    top = max((p for p in protocols if p.tvl_usd and "Ethereum" in p.chains), key=lambda p: p.tvl_usd or 0)
    detail = client.protocol(top.slug)
    assert detail.name and detail.chains
    print(f"\nLIVE /v2/chains: {len(chains)} chains ({sum(c.chain_id is not None for c in chains)} with chainId)")
    print(f"LIVE /protocols: {len(protocols)} protocols parsed; /protocol/{top.slug}: {len(detail.chains)} chains")
    print("LIVE calls:", ledger.records)


def test_live_listing_sync_and_health(factory: sessionmaker[Session], settings: Settings) -> None:
    with transaction(factory) as session:
        sync_registry(session, load_registry(settings.compliance_registry_path))
    with transaction(factory) as session:
        ChainService(session).import_chains(
            settings.chain_data_dir, settings.chains_enabled_path, usage_mode=PERSONAL, actor_id=None
        )
    with transaction(factory) as session:
        sync_providers(session, load_provider_catalog(settings.providers_config_path))
    health = run_health_check(factory, "defillama", settings=settings, secrets=EnvSecretProvider({}),
                              usage_mode=PERSONAL, transport=None)  # fmt: skip
    assert health["contacted"] is True and health["chains_listed"] > 10
    report = run_listing_sync(factory, ListingInput(max_protocols=5), settings=settings, usage_mode=PERSONAL)
    assert 0 < len(report.recorded) <= 5
    with factory() as session:
        rows = session.execute(text(
            "SELECT evidence_class, claim::text, evidence->>'attribution' FROM discovery_observation "
            "WHERE provider_id = 'defillama'")).all()  # fmt: skip
    assert rows and all(r[0] == "third_party_metadata" and "DefiLlama" in r[2] for r in rows)
    assert all("tvl" not in r[1].lower() for r in rows)
    print(f"\nLIVE health: {health}")
    print(f"LIVE listing: listed={report.protocols_listed} on_enabled={report.protocols_on_enabled_chains} "
          f"eligible={report.protocols_eligible} recorded={[r['slug'] for r in report.recorded]}")  # fmt: skip
