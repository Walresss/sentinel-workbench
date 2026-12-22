"""The search for small projects on PostgreSQL (ADR-047): from a listing to stored, scanned source.

One synthetic transport stands in for DefiLlama, its adapter files, CoinGecko and Etherscan. All names, addresses and
sources are invented; nothing here is a live result.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Callable, Iterator
from datetime import date
from typing import Any

import pytest
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from sentinel import cli
from sentinel.chains.service import ChainService
from sentinel.compliance.policy import UsageMode
from sentinel.compliance.registry import load_registry, sync_registry
from sentinel.compliance.service import ComplianceService
from sentinel.contracts.service import THIRD_PARTY_SOURCE, ContractService
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import to_checksum
from sentinel.db.models import Job
from sentinel.db.repositories import DiscoveryRepository, UserRepository
from sentinel.db.session import transaction
from sentinel.jobs.contracts import set_transport_overrides
from sentinel.jobs.executor import WorkerRuntime, execute_job, set_runtime
from sentinel.jobs.service import JobService
from sentinel.jobs.small_projects import JOB_NAME, SmallProjectsInput, run_small_projects, set_transport_override
from sentinel.providers.catalog import load_provider_catalog, sync_providers
from sentinel.providers.etherscan import BASE_URL as ETHERSCAN
from sentinel.providers.jsonrpc import HttpReply
from sentinel.providers.llama_adapters import BASE_URL as ADAPTERS
from sentinel.sandbox import build_sandbox_runner
from sentinel.secrets import EnvSecretProvider

from .conftest import LoggedIn

pytestmark = pytest.mark.integration
PERSONAL: UsageMode = "personal_non_commercial_research"
KEY = "TESTKEYTESTKEYTESTKEYTESTKEY1234"
SOURCE = "pragma solidity 0.8.26; contract %s { function f(address t) external { require(tx.origin == t); } }"


def random_address() -> str:
    return to_checksum(uuid.uuid4().bytes + b"\x01\x02\x03\x04")


class Web:
    """Four services behind one transport. ``source`` maps an address to an Etherscan answer."""

    def __init__(self) -> None:
        self.tag = uuid.uuid4().hex[:8]
        self.vault, self.logic, self.token = random_address(), random_address(), random_address()
        self.urls: list[str] = []
        self.source: dict[str, dict[str, str]] = {
            self.vault.lower(): {"SourceCode": SOURCE % "Proxy", "ContractName": "Proxy", "Proxy": "1",
                                 "Implementation": self.logic},
            self.logic.lower(): {"SourceCode": SOURCE % "Logic", "ContractName": "Logic", "Proxy": "0"},
        }  # fmt: skip

    def protocols(self) -> list[dict[str, Any]]:
        common = {"category": "Yield", "tvl": 1234.5, "audits": "0", "listedAt": 1_765_000_000}
        return [
            {**common, "name": "Tiny", "slug": f"tiny-{self.tag}", "chains": ["Ethereum"], "url": "https://tiny.test",
             "github": ["tiny-org"], "module": "tiny/index.js"},
            {**common, "name": "Coin", "slug": f"coin-{self.tag}", "chains": ["Base"], "module": "coin.js",
             "gecko_id": f"coin-{self.tag}", "listedAt": 1_700_000_000},
            {**common, "name": "Large", "slug": f"large-{self.tag}", "chains": ["Ethereum"], "tvl": 9e6},
        ]  # fmt: skip

    def get(self, url: str, *, timeout: float, max_bytes: int, user_agent: str) -> HttpReply:
        self.urls.append(url)
        if url.endswith("/v2/chains"):
            return ok([{"name": "Ethereum", "chainId": 1, "tvl": 1.0}, {"name": "Base", "chainId": 8453, "tvl": 1.0}])
        if url.endswith("/protocols"):
            return ok(self.protocols())
        if url == f"{ADAPTERS}projects/tiny/index.js":
            return HttpReply(200, {}, f"module.exports = {{ owner: '{self.vault}' }} // SECRET-SAUCE".encode())
        if url.startswith("https://api.coingecko.com/api/v3/coins/coin-"):
            return ok({"platforms": {"base": self.token.lower()}})
        if url.startswith(ETHERSCAN):
            address = url.partition("&address=")[2][:42].lower()
            entry = self.source.get(address, {"SourceCode": ""})
            return ok({"status": "1", "message": "OK", "result": [
                {"CompilerVersion": "v0.8.26+commit.8a97fa7a", "ABI": "[]", **entry}]})  # fmt: skip
        return HttpReply(404, {}, b"")


def ok(payload: Any) -> HttpReply:
    return HttpReply(200, {}, json.dumps(payload).encode())


@pytest.fixture(scope="module")
def ready(factory: sessionmaker[Session], settings: Settings) -> sessionmaker[Session]:
    with transaction(factory) as session:
        sync_registry(session, load_registry(settings.compliance_registry_path))
    with transaction(factory) as session:
        ChainService(session).import_chains(
            settings.chain_data_dir, settings.chains_enabled_path, usage_mode=PERSONAL, actor_id=None
        )
        for chain_id in (1, 8453):
            ChainService(session).set_enabled(chain_id, True, by=uuid.uuid4(), reason="test")
    with transaction(factory) as session:
        sync_providers(session, load_provider_catalog(settings.providers_config_path))
        # the real limit is one request in ten seconds; a test does not wait for it
        session.execute(text("UPDATE provider_config SET rate_limit_per_sec = 1000 WHERE id IN "
                             "('defillama', 'defillama_adapters', 'coingecko', 'etherscan_v2')"))  # fmt: skip
    return factory


@pytest.fixture
def web() -> Iterator[Web]:
    fake = Web()
    set_transport_override(fake)
    set_transport_overrides(None, fake)
    yield fake
    set_transport_override(None)
    set_transport_overrides(None, None)
    set_runtime(None)


@pytest.fixture
def source_allowed(ready: sessionmaker[Session], make_user: Callable[[str], str]) -> None:
    """The operator acknowledges the licence question for published source, as on the page Licences."""
    with transaction(ready) as session:
        operator = UserRepository(session).get_by_username_for_update(make_user("admin"))
        assert operator is not None
        ComplianceService(session).record_review(
            THIRD_PARTY_SOURCE, review_type="operator_acknowledgement", reference="test", scope_note="own research",
            valid_from=date(2026, 1, 1), valid_until=None, recorded_by=operator.id,
        )  # fmt: skip


def search(ready: sessionmaker[Session], settings: Settings, web: Web, **kw: Any) -> dict[str, Any]:
    return run_small_projects(ready, SmallProjectsInput(**kw), settings=settings, secrets=EnvSecretProvider({}),
                              usage_mode=PERSONAL, transport=web)  # fmt: skip


def test_a_search_records_projects_and_addresses_but_no_tvl_and_no_adapter_text(
    ready: sessionmaker[Session], settings: Settings, web: Web
) -> None:
    result = search(ready, settings, web)
    found = {p["slug"]: p for p in result["projects"]}
    assert set(found) == {f"tiny-{web.tag}", f"coin-{web.tag}"} and result["gaps"] == []
    tiny, coin = found[f"tiny-{web.tag}"], found[f"coin-{web.tag}"]
    assert [(c["address"], c["role"]) for c in tiny["contracts"]] == [(web.vault, "holds_funds")]
    assert [(c["address"], c["source"]) for c in coin["contracts"]] == [(web.token, "coingecko")]
    assert (tiny["chain_id"], coin["chain_id"]) == (1, 8453)
    assert not any(u.startswith(ETHERSCAN) for u in web.urls)

    with ready() as session:
        repo = DiscoveryRepository(session)
        protocol = repo.protocol_by_slug(f"tiny-{web.tag}")
        assert protocol is not None and protocol.confidence == "LOW" and protocol.website_url == "https://tiny.test"
        observations = repo.observations_of_protocol(protocol.id)
        assert {o.evidence_class for o in observations} == {"third_party_metadata"}
        stored = json.dumps([[o.claim, o.evidence] for o in observations])
        assert "1234" not in stored and "SECRET-SAUCE" not in stored
        assert '"listed_on": "2025-12-06"' in stored and "between 300 and 5000 USD" in stored
        assert "1234.5" not in json.dumps(result)
        assert not session.execute(text("SELECT count(artifact_id) FROM raw_response WHERE component_id LIKE "
                                        "'data:defillama%'")).scalar_one()  # fmt: skip

    again = search(ready, settings, web)  # both were looked at already
    assert (again["projects_matching"], again["projects"]) == (0, [])


def test_a_search_refuses_what_it_may_not_do(ready: sessionmaker[Session], settings: Settings, web: Web) -> None:
    with pytest.raises(SentinelError) as caught:
        run_small_projects(ready, SmallProjectsInput(), settings=settings, secrets=EnvSecretProvider({}),
                           usage_mode="commercial", transport=web)  # fmt: skip
    assert caught.value.error_class is ErrorClass.POLICY_BLOCKED and web.urls == []
    with pytest.raises(SentinelError) as caught:
        search(ready, settings, web, chain_id=42161)  # switched off
    assert caught.value.error_class is ErrorClass.INVALID_INPUT and web.urls == []
    with pytest.raises(ValueError, match="lowest TVL"):
        SmallProjectsInput(min_tvl_usd=10, max_tvl_usd=5)


def run_jobs(ready: sessionmaker[Session], runtime: WorkerRuntime, first: uuid.UUID) -> list[Job]:
    """Runs a job and everything it started, in this process and in order."""
    queue, done = [first], list[Job]()
    while queue:
        job_id = queue.pop(0)
        with ready() as session:
            row = session.get_one(Job, job_id)
            if row.state == "QUEUED":
                transport_id = row.procrastinate_job_id
                asyncio.run(execute_job(job_id=str(job_id), procrastinate_job_id=transport_id, worker_name="test"))
        with ready() as session:
            done.append(session.get_one(Job, job_id))
            children = text("SELECT id FROM job WHERE parent_job_id = :j ORDER BY created_at")
            queue += session.execute(children, {"j": job_id}).scalars()
    return done


def start(ready: sessionmaker[Session], runtime: WorkerRuntime) -> uuid.UUID:
    with transaction(ready) as session:
        submitted = JobService(
            session, queue_app=runtime.queue_app, sandbox=build_sandbox_runner(runtime.settings)
        ).submit(job_type=JOB_NAME, idempotency_key=f"t:{uuid.uuid4()}", payload={}, requested_by=None,
                 actor_type="system", correlation_id=None, usage_mode=PERSONAL)  # fmt: skip
        return submitted.job.id


def test_the_whole_way_from_listing_to_scanned_source(
    ready: sessionmaker[Session], settings: Settings, web: Web, queue_app: Any, source_allowed: None,
    monkeypatch: pytest.MonkeyPatch, login: Callable[[str], LoggedIn],
) -> None:  # fmt: skip
    runtime = WorkerRuntime(settings=settings, factory=ready, queue_app=queue_app)
    set_runtime(runtime)

    # 1. No key yet: projects are found, no source is asked for, and the job says why.
    first = run_jobs(ready, runtime, start(ready, runtime))
    assert first[0].state == "SUCCEEDED", first[0].error_message
    assert first[0].result is not None and "etherscan_v2" in str(first[0].result["gaps"])
    assert "contract.acquire" not in {j.job_type for j in first}
    assert not any(u.startswith(ETHERSCAN) for u in web.urls)

    # 2. The operator stores a key: the next search finds nothing new and catches up on the source.
    monkeypatch.setenv("SENTINEL_SECRET__ETHERSCAN_API_KEY", KEY)
    jobs = run_jobs(ready, runtime, start(ready, runtime))
    assert {(j.job_type, j.state) for j in jobs} >= {
        (JOB_NAME, "SUCCEEDED"), ("contract.acquire", "SUCCEEDED"), ("analysis.builtin", "SUCCEEDED"),
    }, [(j.job_type, j.state, j.error_message) for j in jobs]  # fmt: skip
    asked = [u for u in web.urls if u.startswith(ETHERSCAN)]
    assert any("chainid=8453" in u for u in asked) and all(u.endswith(f"apikey={KEY}") for u in asked)
    assert len([u for u in asked if web.logic.lower() in u.lower()]) == 1  # the logic behind the proxy, once

    listed = login("viewer").client.get("/api/v1/discovery/small-projects").json()
    project = next(p for p in listed["projects"] if p["name"] == "Tiny" and p["contracts"][0]["address"] == web.vault)
    contracts = {c["address"]: c for c in project["contracts"]}
    assert contracts[web.vault]["role"] == "holds_funds" and contracts[web.logic]["role"] == "implementation"
    assert contracts[web.logic]["verification_status"] == "VERIFIED_PARTIAL"
    assert contracts[web.logic]["contract_name"] == "Logic" and contracts[web.logic]["findings"] >= 1
    assert {s["chain_id"] for s in listed["source"]} == {1, 8453} and "DefiLlama" in listed["attribution"]

    with ready() as session:
        contract_id = uuid.UUID(contracts[web.vault]["contract_id"])
        service = ContractService(session, FilesystemArtifactStore(settings.artifact_root))
        snapshot_id = service.get(contract_id).latest_snapshot_id
        assert snapshot_id is not None
        snapshot = service.snapshot(snapshot_id)
        assert service.get(contract_id).verification_origin == "provider_verified"
        assert snapshot.match_type == "partial" and snapshot.source_component_id == "api:etherscan-v2"
        assert "getsourcecode" in str(snapshot.retrieval_url)
        # the key is in no table that could have taken it
        for table in (
            "job",
            "source_snapshot",
            "contract_evidence",
            "raw_response",
            "audit_event",
            "source_acquisition",
        ):
            found = text(f"SELECT count(*) FROM {table} t WHERE t::text LIKE :k")  # noqa: S608 - names from above
            rows = session.execute(found, {"k": f"%{KEY}%"})
            assert rows.scalar_one() == 0, table


def test_api_and_commands(
    ready: sessionmaker[Session], settings: Settings, web: Web, login: Callable[[str], LoggedIn],
    make_user: Callable[[str], str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    path = "/api/v1/discovery/small-projects"
    assert login("viewer").post(path, json={}).status_code == 403
    analyst = login("analyst")
    created = analyst.post(path, json={"chain_id": 8453, "max_projects": 3})
    assert created.status_code == 201 and created.json()["job_type"] == JOB_NAME
    assert analyst.post(path, json={"min_tvl_usd": 9, "max_tvl_usd": 1}).status_code == 422
    channels = analyst.client.get(path).json()["source"]
    assert all(not c["ready"] and "etherscan_v2: no credential" in " ".join(c["reasons"]) for c in channels)
    assert not any("sourcify" in reason for c in channels for reason in c["reasons"])  # nothing to do about that here

    monkeypatch.setattr("sentinel.cli.get_settings", lambda: settings)
    admin = make_user("admin")
    with transaction(ready) as session:
        ChainService(session).set_enabled(8453, False, by=uuid.uuid4(), reason="test")
    assert cli.main(["chain-enable", "--chain", "8453", "--username", admin, "--reason", "test of the command"]) == 0
    assert "chain 8453 is enabled" in capsys.readouterr().out
    with ready() as session:
        assert session.execute(text("SELECT enabled FROM chain WHERE id = 8453")).scalar_one()


def test_only_an_etherscan_key_is_stored_as_one(
    ready: sessionmaker[Session], settings: Settings, login: Callable[[str], LoggedIn]
) -> None:
    from sentinel.providers.settings import _etherscan_key

    assert _etherscan_key(SecretStr(f" {KEY} ")) == KEY
    with pytest.raises(SentinelError) as caught:
        _etherscan_key(SecretStr("https://api.etherscan.io/?apikey=secret"))
    assert "secret" not in caught.value.safe_message
