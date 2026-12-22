"""End-to-end: an approved standing campaign is picked up by the scheduler of a real ``python -m sentinel.worker``
process, runs seed discovery, submits an ``indexer.range`` child job and indexes a FIXTURE chain (in-process
JSON-RPC server on 127.0.0.1). The fixture proves the wiring; it is not live blockchain discovery.
"""

from __future__ import annotations

import subprocess
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from sentinel.chains.service import ChainService
from sentinel.compliance.registry import load_registry, sync_registry
from sentinel.core.config import BACKEND_ROOT, Settings
from sentinel.core.evm import event_topic
from sentinel.db.repositories import DiscoveryRepository, ProviderRepository
from sentinel.db.session import transaction
from sentinel.discovery.indexer import watches_for
from sentinel.discovery.seeds import load_seeds
from sentinel.providers.catalog import load_provider_catalog, sync_providers

from .conftest import PYTHON, LoggedIn, wait_for, worker_env
from .fixture_chain import FixtureChain, word

pytestmark = pytest.mark.integration
SEPOLIA, MAINNET = 11155111, 1
TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "CANCELLED", "BLOCKED"}


@pytest.fixture
def prepared(factory: sessionmaker[Session], settings: Settings) -> sessionmaker[Session]:
    with transaction(factory) as session:
        sync_registry(session, load_registry(settings.compliance_registry_path))
    with transaction(factory) as session:
        ChainService(session).import_chains(
            settings.chain_data_dir, settings.chains_enabled_path, usage_mode="commercial", actor_id=None
        )
    with transaction(factory) as session:
        sync_providers(session, load_provider_catalog(settings.providers_config_path))
        session.execute(text("UPDATE campaign SET status = 'paused' WHERE status = 'active'"))
    return factory


@pytest.fixture
def fixture_chain() -> Iterator[FixtureChain]:
    with FixtureChain(SEPOLIA, head=40) as chain:
        chain.default_code = b"\x60\x80"  # synthetic: every address "has code" on this fixture chain
        yield chain


@pytest.fixture
def worker_with_rpc(
    settings: Settings, tmp_path: Path
) -> Iterator[Callable[[dict[str, str]], subprocess.Popen[bytes]]]:
    started: list[subprocess.Popen[bytes]] = []

    def _start(extra_env: dict[str, str]) -> subprocess.Popen[bytes]:
        env = {**worker_env(settings), **extra_env}
        log = (tmp_path / "worker.log").open("wb")
        process = subprocess.Popen([PYTHON, "-m", "sentinel.worker", "--name", "discovery-e2e"], cwd=BACKEND_ROOT,
                                   env=env, stdout=log, stderr=subprocess.STDOUT)  # fmt: skip
        log.close()
        started.append(process)
        return process

    yield _start
    for process in started:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=30)


def add_provider(factory: sessionmaker[Session], chain_id: int) -> str:
    provider_id = f"fx_{uuid.uuid4().hex[:12]}"
    with transaction(factory) as session:
        ProviderRepository(session).upsert(
            {
                "id": provider_id, "adapter": "jsonrpc", "capabilities": ["rpc", "onchain_logs"],
                "chain_id": chain_id, "component_id": "data:onchain-public-state", "enabled": True,
                "base_url": None, "url_secret_ref": f"{provider_id}_url", "secret_refs": [],
                "rate_limit_per_sec": 1000, "daily_quota": None, "timeout_ms": 5000,
                "max_response_bytes": 1024 * 1024, "retention_class": "no_store", "retention_hours": None,
                "priority": 1, "options": {"finality": "finalized", "max_log_range": 20},
                "updated_at": datetime.now(UTC),
            }
        )  # fmt: skip
    return provider_id


def job(user: LoggedIn, job_id: str) -> dict[str, Any]:
    body: dict[str, Any] = user.client.get(f"/api/v1/jobs/{job_id}").json()
    return body


def test_standing_campaign_runs_on_schedule_and_indexes_the_fixture_chain(
    prepared: sessionmaker[Session],
    settings: Settings,
    fixture_chain: FixtureChain,
    worker_with_rpc: Callable[[dict[str, str]], subprocess.Popen[bytes]],
    login: Callable[[str], LoggedIn],
) -> None:
    seeds = load_seeds(settings.seeds_dir)
    v2_factory = next(w for w in watches_for(seeds.for_protocols(["uniswap-v2"]), SEPOLIA, {"factory"})).spec.raw
    pair = fixture_chain.random_address()
    fixture_chain.add_log(10, v2_factory, [event_topic("PairCreated(address,address,address,uint256)"),
                                           word(b"\x01" * 20), word(b"\x02" * 20)], word(pair) + word(7))  # fmt: skip
    provider = add_provider(prepared, SEPOLIA)
    worker_with_rpc({f"SENTINEL_SECRET__{provider.upper()}_URL": fixture_chain.url})

    analyst = login("analyst")
    created = analyst.post("/api/v1/campaigns", json={
        "name": "e2e standing discovery", "chains": [SEPOLIA, MAINNET],
        "discovery_methods": ["seed", "factory", "registry"], "provider_allowlist": [provider],
        "sources": {"protocols": ["uniswap-v2", "aave-v3"]},
        "block_ranges": {str(SEPOLIA): {"start_block": 0, "max_blocks_per_run": 1000}},
        "budgets": {"max_code_checks_per_run": 5}, "cadence_minutes": 60,
    })  # fmt: skip
    assert created.status_code == 201, created.text
    cid = created.json()["id"]
    lead = login("lead")
    approval = {"decision": "approved", "valid_until": (datetime.now(UTC) + timedelta(days=7)).isoformat(),
                "reason": "e2e standing campaign"}  # fmt: skip
    assert lead.post(f"/api/v1/campaigns/{cid}/approvals", json=approval).status_code == 200

    try:
        # Nobody requests a run: the worker's per-minute scheduler must pick the approved campaign up by itself.
        jobs = wait_for(lambda: lead.client.get(f"/api/v1/campaigns/{cid}/jobs").json(), timeout=100, interval=1)
        cycle_id = next(j["id"] for j in jobs if j["job_type"] == "campaign.cycle")
        cycle = wait_for(lambda: (j := job(lead, cycle_id))["state"] in TERMINAL and j, timeout=60)
        assert cycle["state"] == "SUCCEEDED", cycle
        output, gaps = cycle["result"]["output"], cycle["result"]["gaps"]
        assert output["seed"]["protocols"] == 2
        by_chain = {entry["chain_id"]: entry for entry in output["onchain"]}
        assert by_chain[SEPOLIA]["status"] == "SUBMITTED" and by_chain[SEPOLIA]["provider_id"] == provider
        assert by_chain[MAINNET]["status"] == "NO_READY_PROVIDER"
        assert any(g.startswith("chain 1: on-chain discovery not run, no READY provider") for g in gaps)

        child_id = by_chain[SEPOLIA]["job_id"]
        child = wait_for(lambda: (j := job(lead, child_id))["state"] in TERMINAL and j, timeout=60)
        assert child["state"] == "SUCCEEDED", child
        assert child["parent_job_id"] == cycle_id and child["campaign_id"] == cid
        child_out = child["result"]["output"]
        assert [w["new_observations"] for w in child_out["watches"]] == [1]
        assert child_out["provider_calls"] > 0 and 0 < child_out["code_checks"] <= 5

        with prepared() as session:
            repo = DiscoveryRepository(session)
            contract = repo.contract_at(SEPOLIA, pair)
            assert contract is not None  # code checks are budgeted (5 per run, oldest first)
            observation = session.execute(
                text("SELECT job_id, campaign_id, method FROM discovery_observation "
                     "WHERE contract_id = :c AND method = 'factory'"), {"c": contract.id}
            ).one()  # fmt: skip
            assert str(observation.job_id) == child_id and str(observation.campaign_id) == cid

        admin = login("admin")
        ok = admin.post(f"/api/v1/providers/{provider}/health-checks").json()["id"]
        unconfigured = admin.post("/api/v1/providers/rpc_sepolia_selfhosted/health-checks").json()["id"]
        checked = wait_for(lambda: (j := job(admin, ok))["state"] in TERMINAL and j, timeout=60)
        assert checked["state"] == "SUCCEEDED"
        assert checked["result"]["output"]["contacted"] is True
        assert checked["result"]["output"]["finalized_block"] == 40
        honest = wait_for(lambda: (j := job(admin, unconfigured))["state"] in TERMINAL and j, timeout=60)
        assert honest["result"]["output"] == {
            **honest["result"]["output"],
            "contacted": False,
            "status": "NOT_CONFIGURED",
        }
    finally:
        with transaction(prepared) as session:
            session.execute(text("UPDATE campaign SET status = 'paused' WHERE id = :c"), {"c": cid})
