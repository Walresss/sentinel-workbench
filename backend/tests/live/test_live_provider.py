"""LIVE provider tests — opt-in only.

They contact a real RPC endpoint, so they run only when an operator has:
1. configured the provider in config/providers.yaml and set its endpoint secret (SENTINEL_SECRET__<REF>), and
2. cleared its compliance component for the usage mode (policy), and
3. set SENTINEL_LIVE_PROVIDER_ID=<provider id> for this test run.

Only read-only calls are made (eth_chainId, finalized block). Without that setup every test here is SKIPPED, and a
skipped live test must never be reported as live discovery having been verified.
"""

from __future__ import annotations

import os

import pytest
from sqlalchemy.orm import Session, sessionmaker

from sentinel.chains.service import ChainService
from sentinel.compliance.registry import load_registry, sync_registry
from sentinel.core.config import Settings
from sentinel.db.session import transaction
from sentinel.jobs.discovery import run_health_check
from sentinel.providers.catalog import load_provider_catalog, sync_providers
from sentinel.secrets import build_secret_provider

PROVIDER_ID = os.environ.get("SENTINEL_LIVE_PROVIDER_ID", "")
pytestmark = [
    pytest.mark.live,
    pytest.mark.integration,
    pytest.mark.skipif(not PROVIDER_ID, reason="no authorized live provider configured (SENTINEL_LIVE_PROVIDER_ID)"),
]


def test_live_provider_health_check(factory: sessionmaker[Session], settings: Settings) -> None:
    with transaction(factory) as session:
        sync_registry(session, load_registry(settings.compliance_registry_path))
    with transaction(factory) as session:
        ChainService(session).import_chains(
            settings.chain_data_dir, settings.chains_enabled_path, usage_mode=settings.usage_mode, actor_id=None
        )
    with transaction(factory) as session:
        sync_providers(session, load_provider_catalog(settings.providers_config_path))
    result = run_health_check(
        factory,
        PROVIDER_ID,
        settings=settings,
        secrets=build_secret_provider(settings),
        usage_mode=settings.usage_mode,
        transport=None,
    )
    assert result["status"] == "READY", result
    assert result["contacted"] is True and result["finalized_block"] > 0
