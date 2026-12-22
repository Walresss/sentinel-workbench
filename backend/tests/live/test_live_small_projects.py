"""LIVE search for small projects (ADR-047) — opt-in only (SENTINEL_LIVE_SMALL_PROJECTS=1).

Asks DefiLlama, its public adapter files and, where needed, CoinGecko for five projects: about ten read-only requests.
What is found goes into the throw-away test database. Etherscan is not part of it: it needs the operator's key.
Skipped tests must never be reported as live validation.
"""

from __future__ import annotations

import os

import pytest
from sqlalchemy.orm import Session, sessionmaker

from sentinel.chains.service import ChainService
from sentinel.compliance.policy import UsageMode
from sentinel.compliance.registry import load_registry, sync_registry
from sentinel.core.config import Settings
from sentinel.db.session import transaction
from sentinel.jobs.small_projects import SmallProjectsInput, run_small_projects
from sentinel.providers.catalog import load_provider_catalog, sync_providers
from sentinel.secrets import EnvSecretProvider

PERSONAL: UsageMode = "personal_non_commercial_research"
pytestmark = [
    pytest.mark.live,
    pytest.mark.integration,
    pytest.mark.skipif(
        os.environ.get("SENTINEL_LIVE_SMALL_PROJECTS") != "1", reason="set SENTINEL_LIVE_SMALL_PROJECTS=1"
    ),
]


def test_live_search_finds_projects_with_contracts(factory: sessionmaker[Session], settings: Settings) -> None:
    with transaction(factory) as session:
        sync_registry(session, load_registry(settings.compliance_registry_path))
    with transaction(factory) as session:
        ChainService(session).import_chains(
            settings.chain_data_dir, settings.chains_enabled_path, usage_mode=PERSONAL, actor_id=None
        )
    with transaction(factory) as session:
        sync_providers(session, load_provider_catalog(settings.providers_config_path))
    result = run_small_projects(factory, SmallProjectsInput(max_projects=5), settings=settings,
                                secrets=EnvSecretProvider({}), usage_mode=PERSONAL)  # fmt: skip
    for project in result["projects"]:
        print(project)
    assert result["gaps"] == [] and result["projects_matching"] >= len(result["projects"]) == 5
    assert {p["chain_id"] for p in result["projects"]} <= {1, 8453}
    assert result["without_address"] < 5
