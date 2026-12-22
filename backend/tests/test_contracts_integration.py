"""Contract intelligence on PostgreSQL.

On-chain parts run against ``FixtureChain`` (a synthetic JSON-RPC server on 127.0.0.1) and Sourcify parts against
synthetic replies in the documented v2 shape. They prove Sentinel's logic; they are not live blockchain or live
Sourcify results and must never be reported as such.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from sentinel import cli
from sentinel.auth.permissions import Permission
from sentinel.auth.service import AuthService
from sentinel.chains.service import ChainService
from sentinel.compliance.policy import UsageMode
from sentinel.compliance.registry import load_registry, sync_registry
from sentinel.contracts import bytecode as bc
from sentinel.contracts.service import THIRD_PARTY_SOURCE, ContractService
from sentinel.contracts.sources import build_bundle
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import to_checksum
from sentinel.db.models import Contract
from sentinel.db.repositories import ComplianceRepository, ProviderRepository
from sentinel.db.session import transaction
from sentinel.jobs.contracts import run_acquisition, run_change_sweep, run_onchain_check
from sentinel.providers.catalog import load_provider_catalog, sync_providers
from sentinel.providers.jsonrpc import HttpReply
from sentinel.secrets import EnvSecretProvider, SecretProvider

from .conftest import LoggedIn, wait_for
from .fixture_chain import FixtureChain, word

pytestmark = pytest.mark.integration
PERSONAL: UsageMode = "personal_non_commercial_research"
MAINNET = 1
ATTEST = "I wrote this source and may analyse it."
# synthetic runtime code ending in a solc 0.8.7 metadata trailer
CODE_A = b"\x60\x80" + bytes.fromhex("a2646970667358221220" + "5a" * 32 + "64736f6c63430008070033")
CODE_B = b"\x60\x81" + CODE_A[2:]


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


@pytest.fixture
def analyst(ready: sessionmaker[Session], settings: Settings, make_user: Callable[[str], str]) -> uuid.UUID:
    username = make_user("analyst")
    with transaction(ready) as session:
        return AuthService(session, settings).local_operator(username, Permission.CONTRACTS_MANAGE)


@pytest.fixture
def chain(ready: sessionmaker[Session]) -> Iterator[tuple[FixtureChain, SecretProvider]]:
    """A fixture RPC provider for chain 1, removed again so other tests see the honest NOT_CONFIGURED state."""
    provider_id = f"fx_{uuid.uuid4().hex[:12]}"
    values: dict[str, Any] = {
        "id": provider_id, "adapter": "jsonrpc", "capabilities": ["rpc"], "chain_id": MAINNET,
        "component_id": "data:onchain-public-state", "enabled": True, "base_url": None,
        "url_secret_ref": f"{provider_id}_url", "secret_refs": [], "rate_limit_per_sec": 1000, "daily_quota": None,
        "timeout_ms": 5000, "max_response_bytes": 1024 * 1024, "retention_class": "no_store", "retention_hours": None,
        "priority": 1, "options": {"finality": "finalized"}, "updated_at": datetime.now(UTC),
    }  # fmt: skip
    with transaction(ready) as session:
        ProviderRepository(session).upsert(values)
    with FixtureChain(MAINNET) as server:
        yield server, EnvSecretProvider({f"SENTINEL_SECRET__{provider_id.upper()}_URL": server.url})
    with transaction(ready) as session:
        ProviderRepository(session).upsert({**values, "enabled": False})


def service(session: Session, settings: Settings) -> ContractService:
    return ContractService(session, FilesystemArtifactStore(settings.artifact_root))


def register(factory: sessionmaker[Session], settings: Settings, address: bytes, by: uuid.UUID) -> uuid.UUID:
    with transaction(factory) as session:
        contract, created = service(session, settings).register(
            MAINNET, to_checksum(address), usage_mode=PERSONAL, by=by
        )
        assert created
        return contract.id


def upload(
    factory: sessionmaker[Session], settings: Settings, contract_id: uuid.UUID, by: uuid.UUID, files: dict[str, str],
    *, version: str | None = "0.8.7", name: str | None = "Vault", libraries: dict[str, Any] | None = None,
) -> Any:  # fmt: skip
    bundle = build_bundle(
        list(files.items()), language="Solidity", compiler_version=version,
        settings={"libraries": libraries} if libraries else {}, contract_name=name,
    )  # fmt: skip
    with transaction(factory) as session:
        return service(session, settings).upload_source(
            contract_id, bundle, None, attestation=ATTEST, usage_mode=PERSONAL, by=by
        )


def state(factory: sessionmaker[Session], contract_id: uuid.UUID) -> Contract:
    with factory() as session:
        contract = session.get(Contract, contract_id)
        assert contract is not None
        session.expunge(contract)
        return contract


def current(factory: sessionmaker[Session], settings: Settings, contract_id: uuid.UUID, status: str) -> set[Any]:
    with factory() as session:
        return {
            (r.relation, bytes(target.address))
            for r, source, target in service(session, settings).relations(contract_id)
            if r.status == status and source.id == contract_id
        }


def random_address() -> bytes:
    return uuid.uuid4().bytes + b"\x01\x02\x03\x04"


# --- identity and snapshots ----------


def test_registration_validates_chain_and_address(
    ready: sessionmaker[Session], settings: Settings, analyst: uuid.UUID
) -> None:
    address = random_address()
    contract_id = register(ready, settings, address, analyst)
    contract = state(ready, contract_id)
    assert (contract.verification_status, contract.analysis_readiness) == ("NOT_CHECKED", "SOURCE_UNAVAILABLE")
    with transaction(ready) as session:
        svc = service(session, settings)
        again, created = svc.register(MAINNET, "0x" + address.hex(), usage_mode=PERSONAL, by=analyst)
        assert again.id == contract_id and not created
        bad_checksum = to_checksum(address).swapcase().replace("0X", "0x")
        for chain_id, raw, expected in (
            (MAINNET, bad_checksum, ErrorClass.INVALID_INPUT),
            (MAINNET, "0x1234", ErrorClass.INVALID_INPUT),
            (MAINNET, "0x" + "00" * 20, ErrorClass.INVALID_INPUT),
            (999_999_999, "0x" + address.hex(), ErrorClass.NOT_FOUND),
        ):
            with pytest.raises(SentinelError) as exc:
                svc.register(chain_id, raw, usage_mode=PERSONAL, by=analyst)
            assert exc.value.error_class is expected


def test_snapshots_are_versioned_deduplicated_and_diffed(
    ready: sessionmaker[Session], settings: Settings, analyst: uuid.UUID
) -> None:
    contract_id = register(ready, settings, random_address(), analyst)
    first = upload(ready, settings, contract_id, analyst, {"Vault.sol": "contract Vault {}", "Old.sol": "library O {}"})
    assert first.created
    contract = state(ready, contract_id)
    assert (contract.verification_status, contract.verification_origin) == ("MANUAL_SOURCE", "manual_attested")
    assert contract.analysis_readiness == "READY"

    same = upload(ready, settings, contract_id, analyst, {"Old.sol": "library O {}", "Vault.sol": "contract Vault {}"})
    assert not same.created and same.snapshot.id == first.snapshot.id

    second = upload(ready, settings, contract_id, analyst, {"Vault.sol": "contract Vault { uint x; }"})
    with ready() as session:
        svc = service(session, settings)
        snapshot = svc.snapshot(second.snapshot.id)
        assert snapshot.supersedes_snapshot_id == first.snapshot.id
        diff = svc.diff(snapshot.id)
        assert diff is not None
        assert (diff["modified"], diff["removed"], diff["added"]) == (["Vault.sol"], ["Old.sol"], [])
        assert len(svc.snapshots(contract_id)) == 2  # the first version is preserved
        old = {f.path: svc.file_content(first.snapshot.id, f.id)[1] for f in svc.files(first.snapshot.id)}
        assert old["Vault.sol"] == b"contract Vault {}"
        assert [e.method for e in svc.changes(contract_id)] == ["source_change"]

    back = upload(ready, settings, contract_id, analyst, {"Vault.sol": "contract Vault {}", "Old.sol": "library O {}"})
    assert not back.created
    assert state(ready, contract_id).latest_snapshot_id == first.snapshot.id  # re-pointed, not duplicated


@pytest.mark.parametrize(
    ("files", "kwargs", "reason"),
    [
        ({"Vault.sol": "contract Vault {}"}, {"version": None}, "compiler version unknown"),
        ({"Vault.sol": 'import "./Missing.sol"; contract Vault {}'}, {}, "import(s) are not contained"),
        ({"Vault.sol": "contract Other {}"}, {}, "not declared"),
    ],
)
def test_incomplete_source_is_not_reported_ready(
    ready: sessionmaker[Session], settings: Settings, analyst: uuid.UUID, files: Any, kwargs: Any, reason: str
) -> None:
    contract_id = register(ready, settings, random_address(), analyst)
    upload(ready, settings, contract_id, analyst, files, **kwargs)
    contract = state(ready, contract_id)
    assert contract.analysis_readiness == "INCOMPLETE_METADATA" and reason in contract.readiness_reason


def test_several_linked_libraries_stay_current_until_a_new_snapshot_drops_them(
    ready: sessionmaker[Session], settings: Settings, analyst: uuid.UUID
) -> None:
    contract_id = register(ready, settings, random_address(), analyst)
    one, two = random_address(), random_address()
    files = {"Vault.sol": "contract Vault {}"}
    libs = {"L.sol": {"One": "0x" + one.hex(), "Two": "0x" + two.hex(), "Bad": "nonsense"}}
    upload(ready, settings, contract_id, analyst, files, libraries=libs)
    assert current(ready, settings, contract_id, "current") == {("library_link", one), ("library_link", two)}
    upload(ready, settings, contract_id, analyst, files, libraries={"L.sol": {"One": "0x" + one.hex()}})
    assert current(ready, settings, contract_id, "current") == {("library_link", one)}
    assert current(ready, settings, contract_id, "historical") == {("library_link", two)}


# --- acquisition chain ----------


class FakeSourcify:
    def __init__(self, *replies: tuple[int, Any]) -> None:
        self.replies, self.urls = list(replies), list[str]()

    def get(self, url: str, *, timeout: float, max_bytes: int, user_agent: str) -> HttpReply:
        self.urls.append(url)
        status, body = self.replies.pop(0)
        return HttpReply(status, {"retry-after": "0"}, json.dumps(body).encode())


def verified(sources: dict[str, str], match: str = "exact_match") -> dict[str, Any]:
    return {
        "match": match, "sources": {p: {"content": c} for p, c in sources.items()},
        "abi": [{"type": "function", "name": "pay", "stateMutability": "payable", "inputs": [], "outputs": []}],
        "compilation": {"language": "Solidity", "compilerVersion": "0.8.7+commit.e28d00a7", "compilerSettings": {},
                        "name": "Vault", "fullyQualifiedName": "Vault.sol:Vault"},
        "proxyResolution": {"isProxy": True, "proxyType": "EIP1967Proxy",
                            "implementations": [{"address": "0x" + "33" * 20}]},
    }  # fmt: skip


def test_unresolved_source_providers_are_blocked_and_never_contacted(
    ready: sessionmaker[Session], settings: Settings, analyst: uuid.UUID
) -> None:
    contract_id = register(ready, settings, random_address(), analyst)
    fake = FakeSourcify()
    result = run_acquisition(ready, contract_id, settings=settings, secrets=EnvSecretProvider({}),
                             usage_mode=PERSONAL, transport=fake)  # fmt: skip
    assert (result["outcome"], result["attempts"], fake.urls) == ("BLOCKED_BY_POLICY", [], [])
    blocked = {b["provider_id"]: b["status"] for b in result["blocked_providers"]}
    assert blocked["sourcify"] == "BLOCKED_TERMS_UNVERIFIED"
    assert {"etherscan_v2", "blockscout"} <= set(blocked)
    contract = state(ready, contract_id)
    assert (contract.verification_status, contract.analysis_readiness) == ("BLOCKED_BY_POLICY", "BLOCKED_BY_POLICY")


@pytest.fixture
def sourcify_allowed(ready: sessionmaker[Session], settings: Settings) -> Iterator[None]:
    """Test-only: pretend the permission questions were settled, then restore the real registry and catalog."""
    with transaction(ready) as session:
        for component_id in ("api:sourcify", THIRD_PARTY_SOURCE):
            component = ComplianceRepository(session).get(component_id)
            assert component is not None
            component.personal_status = "ALLOWED"
        row = ProviderRepository(session).get("sourcify")
        assert row is not None
        row.enabled = True
    yield
    with transaction(ready) as session:
        sync_registry(session, load_registry(settings.compliance_registry_path))
    with transaction(ready) as session:
        sync_providers(session, load_provider_catalog(settings.providers_config_path))


def test_a_permitted_channel_still_needs_the_third_party_source_permission(
    ready: sessionmaker[Session], settings: Settings, analyst: uuid.UUID, sourcify_allowed: None
) -> None:
    with transaction(ready) as session:
        component = ComplianceRepository(session).get(THIRD_PARTY_SOURCE)
        assert component is not None
        component.personal_status = None  # back to REVIEW_REQUIRED
    contract_id = register(ready, settings, random_address(), analyst)
    fake = FakeSourcify()
    result = run_acquisition(ready, contract_id, settings=settings, secrets=EnvSecretProvider({}),
                             usage_mode=PERSONAL, transport=fake)  # fmt: skip
    assert (result["outcome"], fake.urls) == ("BLOCKED_BY_POLICY", [])
    reasons = {b["provider_id"]: b["reason"] for b in result["blocked_providers"]}
    assert reasons["sourcify"].startswith(THIRD_PARTY_SOURCE)


def test_acquisition_outcomes_with_a_permitted_provider(
    ready: sessionmaker[Session], settings: Settings, analyst: uuid.UUID, sourcify_allowed: None
) -> None:
    contract_id = register(ready, settings, random_address(), analyst)

    def acquire(*replies: tuple[int, Any]) -> tuple[dict[str, Any], Contract]:
        result = run_acquisition(ready, contract_id, settings=settings, secrets=EnvSecretProvider({}),
                                 usage_mode=PERSONAL, transport=FakeSourcify(*replies))  # fmt: skip
        return result, state(ready, contract_id)

    result, contract = acquire((404, {}))
    assert (result["outcome"], contract.verification_status) == ("UNVERIFIED", "UNVERIFIED")
    assert contract.analysis_readiness == "SOURCE_UNAVAILABLE"  # no source is ever made up
    result, contract = acquire((503, {}), (503, {}), (503, {}))
    assert (result["outcome"], contract.verification_status) == ("PROVIDER_UNAVAILABLE", "PROVIDER_UNAVAILABLE")
    result, contract = acquire((200, verified({"../../evil.sol": "contract Vault {}"})))
    assert result["attempts"][0]["outcome"] == "ERROR" and contract.latest_snapshot_id is None

    source = {"Vault.sol": "contract Vault {}"}
    result, contract = acquire((200, verified(source)))
    assert (result["outcome"], contract.verification_status) == ("ACQUIRED", "VERIFIED_EXACT")
    assert contract.analysis_readiness == "READY"
    with ready() as session:
        svc = service(session, settings)
        assert svc.abi(uuid.UUID(result["snapshot_id"]))[1]["payable_functions"] == 1
        claim = next(e for e in svc.evidence(contract_id) if e.method == "provider_metadata")
        assert claim.evidence_class == "third_party_metadata"
        assert claim.detail["implementations"] == ["0x" + "33" * 20]
        assert svc.relations(contract_id) == []  # a provider's proxy claim is not on-chain evidence
        bodies = session.execute(text("SELECT count(artifact_id) FROM raw_response WHERE provider_id = 'sourcify'"))
        assert bodies.scalar_one() == 0
    assert acquire((200, verified(source)))[0]["outcome"] == "DUPLICATE"

    # an operator upload is kept, but does not displace the provider-verified snapshot
    manual = upload(ready, settings, contract_id, analyst, {"Vault.sol": "contract Vault { uint y; }"})
    contract = state(ready, contract_id)
    assert manual.created and not manual.is_latest
    assert (contract.verification_status, str(contract.latest_snapshot_id)) == ("VERIFIED_EXACT", result["snapshot_id"])


# --- on-chain inspection (fixture chain) ----------


def test_without_an_rpc_provider_nothing_is_contacted_or_claimed(
    ready: sessionmaker[Session], settings: Settings, analyst: uuid.UUID
) -> None:
    contract_id = register(ready, settings, random_address(), analyst)
    result = run_onchain_check(ready, contract_id, settings=settings, secrets=EnvSecretProvider({}),
                               usage_mode=PERSONAL)  # fmt: skip
    assert result["contacted"] is False and result["proxy_status"] == "unknown_no_rpc"
    assert {"provider_id": "rpc_ethereum_publicnode", "status": "DISABLED_BY_OPERATOR"} in result["skipped_providers"]
    with ready() as session:
        assert service(session, settings).evidence(contract_id) == []


def test_proxy_upgrade_is_detected_with_history(
    ready: sessionmaker[Session], settings: Settings, analyst: uuid.UUID, chain: tuple[FixtureChain, SecretProvider]
) -> None:
    server, secrets = chain
    proxy, impl_one, impl_two, admin = (random_address() for _ in range(4))
    contract_id = register(ready, settings, proxy, analyst)
    server.code[proxy] = CODE_A
    server.storage[(proxy, bc.EIP1967_IMPLEMENTATION_SLOT)] = word(impl_one)
    server.storage[(proxy, bc.EIP1967_ADMIN_SLOT)] = word(admin)

    def check() -> dict[str, Any]:
        return run_onchain_check(ready, contract_id, settings=settings, secrets=secrets, usage_mode=PERSONAL)

    first = check()
    assert first["proxy"] is True and first["relations_changed"] == [] and first["code_changed"] is False
    assert current(ready, settings, contract_id, "current") == {("implementation", impl_one), ("admin", admin)}
    contract = state(ready, contract_id)
    assert (contract.kind, contract.proxy_status, contract.compiler_hint) == ("proxy", "proxy", "solc 0.8.7")
    assert contract.next_change_check_at is not None
    with ready() as session:
        target = service(session, settings).by_address(MAINNET, to_checksum(impl_one))
        assert target.kind == "implementation"

    assert check()["evidence"] == 0  # nothing changed: no duplicate evidence rows

    server.storage[(proxy, bc.EIP1967_IMPLEMENTATION_SLOT)] = word(impl_two)
    del server.storage[(proxy, bc.EIP1967_ADMIN_SLOT)]
    assert set(check()["relations_changed"]) == {"implementation", "admin"}
    assert current(ready, settings, contract_id, "current") == {("implementation", impl_two)}
    assert current(ready, settings, contract_id, "historical") == {("implementation", impl_one), ("admin", admin)}
    with ready() as session:
        changes = service(session, settings).changes(contract_id)
        upgrade = next(c for c in changes if c.detail.get("relation") == "implementation")
        assert upgrade.detail["previous"] == [to_checksum(impl_one)]
        assert upgrade.detail["current"] == [to_checksum(impl_two)]
    assert not any(m.startswith(("eth_send", "eth_sign", "personal_")) for m in server.methods)


def test_beacon_minimal_and_legacy_proxies(
    ready: sessionmaker[Session], settings: Settings, analyst: uuid.UUID, chain: tuple[FixtureChain, SecretProvider]
) -> None:
    server, secrets = chain
    beacon, impl, broken_beacon = random_address(), random_address(), random_address()
    minimal_code = bytes.fromhex("363d3d373d3d3d363d73") + impl + bytes.fromhex("5af43d82803e903d91602b57fd5bf3")
    server.calls[(beacon, bc.BEACON_IMPLEMENTATION_SELECTOR)] = word(impl)
    cases: list[tuple[bytes, dict[bytes, bytes], set[Any]]] = [
        (CODE_A, {bc.EIP1967_BEACON_SLOT: beacon}, {("beacon", beacon), ("implementation", impl)}),
        (CODE_A, {bc.EIP1967_BEACON_SLOT: broken_beacon}, {("beacon", broken_beacon)}),  # beacon call reverts
        (CODE_A, {bc.EIP1822_PROXIABLE_SLOT: impl}, {("implementation", impl)}),
        (minimal_code, {}, {("minimal_proxy_target", impl)}),
        (CODE_A, {}, set()),
    ]
    for code, slots, expected in cases:
        address = random_address()
        server.code[address] = code
        for slot, value in slots.items():
            server.storage[(address, slot)] = word(value)
        contract_id = register(ready, settings, address, analyst)
        result = run_onchain_check(ready, contract_id, settings=settings, secrets=secrets, usage_mode=PERSONAL)
        assert current(ready, settings, contract_id, "current") == expected
        assert result["proxy"] is bool({r for r, _ in expected} & {"implementation", "minimal_proxy_target"})


def test_changed_code_makes_the_source_stale_until_new_source_arrives(
    ready: sessionmaker[Session], settings: Settings, analyst: uuid.UUID, chain: tuple[FixtureChain, SecretProvider]
) -> None:
    server, secrets = chain
    address = random_address()
    server.code[address] = CODE_A
    contract_id = register(ready, settings, address, analyst)
    upload(ready, settings, contract_id, analyst, {"Vault.sol": "contract Vault {}"})

    def sweep() -> dict[str, Any]:
        with transaction(ready) as session:  # make it due now
            contract = session.get(Contract, contract_id)
            assert contract is not None
            contract.next_change_check_at = datetime.now(UTC) - timedelta(minutes=1)
        return run_change_sweep(ready, 200, settings=settings, secrets=secrets, usage_mode=PERSONAL)

    assert str(contract_id) not in sweep()["changed_contracts"]
    assert state(ready, contract_id).analysis_readiness == "READY"
    server.code[address] = CODE_B
    assert str(contract_id) in sweep()["changed_contracts"]
    assert state(ready, contract_id).analysis_readiness == "STALE_SOURCE"
    upload(ready, settings, contract_id, analyst, {"Vault.sol": "contract Vault {}"})
    assert state(ready, contract_id).analysis_readiness == "STALE_SOURCE"  # the same source cannot explain new code
    upload(ready, settings, contract_id, analyst, {"Vault.sol": "contract Vault { uint v2; }"})
    assert state(ready, contract_id).analysis_readiness == "READY"

    server.code[address] = b""
    sweep()
    contract = state(ready, contract_id)
    assert (contract.kind, contract.analysis_readiness) == ("not_deployed", "NOT_A_CONTRACT")


def test_compiler_mismatch_needs_review(
    ready: sessionmaker[Session], settings: Settings, analyst: uuid.UUID, chain: tuple[FixtureChain, SecretProvider]
) -> None:
    server, secrets = chain
    address = random_address()
    server.code[address] = CODE_A  # metadata says solc 0.8.7
    contract_id = register(ready, settings, address, analyst)
    upload(ready, settings, contract_id, analyst, {"Vault.sol": "contract Vault {}"}, version="0.8.20")
    run_onchain_check(ready, contract_id, settings=settings, secrets=secrets, usage_mode=PERSONAL)
    contract = state(ready, contract_id)
    assert contract.analysis_readiness == "NEEDS_REVIEW" and "0.8.7" in contract.readiness_reason


# --- API ----------


def test_contract_api_upload_view_download_and_link(
    ready: sessionmaker[Session], login: Callable[[str], LoggedIn]
) -> None:
    analyst = login("analyst")
    address = to_checksum(random_address())
    created = analyst.post("/api/v1/contracts", json={"chain_id": MAINNET, "address": address})
    assert created.status_code == 201 and created.json()["address"] == address
    cid = created.json()["id"]
    assert analyst.post("/api/v1/contracts", json={"chain_id": MAINNET, "address": address}).status_code == 200

    hostile = "<script>alert(1)</script> contract Vault {}"
    body = {
        "standard_json": {"language": "Solidity", "sources": {"src/Vault.sol": {"content": hostile}}, "settings": {}},
        "compiler_version": "0.8.20", "contract_name": "src/Vault.sol:Vault", "attestation": ATTEST,
        "abi": [{"type": "function", "name": "f", "stateMutability": "view", "inputs": [], "outputs": []}],
    }  # fmt: skip
    url = f"/api/v1/contracts/{cid}/sources"
    uploaded = analyst.post(url, json=body)
    assert uploaded.status_code == 201, uploaded.text
    assert analyst.post(url, json=body).status_code == 200
    assert analyst.post(url, json={**body, "attestation": "no"}).status_code == 422
    assert analyst.post(url, json={**body, "files": [{"path": "a.sol", "content": "x"}]}).status_code == 422
    traversal = {**body, "contract_name": None, "standard_json": {"sources": {"../x.sol": {"content": "x"}}}}
    assert 400 <= analyst.post(url, json=traversal).status_code < 500

    detail = analyst.client.get(f"/api/v1/contracts/by-address/1/{address}").json()
    assert detail["contract"]["analysis_readiness"] == "READY"
    sid = detail["latest_snapshot"]["id"]
    snapshot = analyst.client.get(f"/api/v1/snapshots/{sid}").json()
    assert snapshot["files"][0]["path"] == "src/Vault.sol" and snapshot["diff"] is None
    assert analyst.client.get(f"/api/v1/snapshots/{sid}/abi").json()["summary"]["read_only_functions"] == 1
    file = analyst.client.get(f"/api/v1/snapshots/{sid}/files/{snapshot['files'][0]['id']}")
    assert file.text == hostile and file.headers["content-type"].startswith("text/plain")
    assert file.headers["content-disposition"] == 'attachment; filename="Vault.sol"'
    assert file.headers["x-content-type-options"] == "nosniff"
    assert analyst.client.get(f"/api/v1/snapshots/{sid}/files/{uuid.uuid4()}").status_code == 404
    listed = analyst.client.get("/api/v1/contracts", params={"readiness": "READY", "limit": 200}).json()["items"]
    assert cid in {c["id"] for c in listed}

    job = analyst.post(f"/api/v1/contracts/{cid}/retrievals").json()
    assert job["job_type"] == "contract.acquire"
    assert analyst.post(f"/api/v1/contracts/{uuid.uuid4()}/retrievals").status_code == 404

    slug = f"vault-{uuid.uuid4().hex[:8]}"
    protocol = analyst.post("/api/v1/protocols", json={
        "slug": slug, "name": "Vault", "evidence_url": "https://example.com/docs"}).json()  # fmt: skip
    link = {"contract_id": cid, "role": "vault", "evidence_url": "https://example.com/addresses"}
    linked = analyst.post(f"/api/v1/protocols/{protocol['id']}/contracts", json=link)
    assert linked.status_code == 201, linked.text
    assert linked.json()["review_status"] == "candidate"  # never official without review
    assert analyst.client.get(f"/api/v1/contracts/{cid}").json()["associations"][0]["protocol_slug"] == slug


def test_contract_api_permissions(ready: sessionmaker[Session], login: Callable[[str], LoggedIn]) -> None:
    viewer = login("viewer")
    body = {"chain_id": MAINNET, "address": to_checksum(random_address())}
    assert viewer.post("/api/v1/contracts", json=body).status_code == 403
    assert viewer.client.get("/api/v1/contracts").status_code == 200
    viewer.client.cookies.clear()
    assert viewer.client.get("/api/v1/contracts").status_code == 401


def test_contract_jobs_run_in_a_real_worker_and_report_missing_infrastructure(
    ready: sessionmaker[Session], login: Callable[[str], LoggedIn], start_worker: Callable[[str], Any]
) -> None:
    analyst = login("analyst")
    created = analyst.post("/api/v1/contracts", json={"chain_id": MAINNET, "address": to_checksum(random_address())})
    cid = created.json()["id"]
    jobs = [analyst.post(f"/api/v1/contracts/{cid}/{kind}").json()["id"] for kind in ("retrievals", "onchain-checks")]
    start_worker("contracts-worker")

    def finished(job_id: str) -> Any:
        job = analyst.client.get(f"/api/v1/jobs/{job_id}").json()
        return job if job["state"] in ("SUCCEEDED", "FAILED", "BLOCKED", "TIMED_OUT") else None

    retrieval = wait_for(lambda: finished(jobs[0]), timeout=90, interval=0.5)
    check = wait_for(lambda: finished(jobs[1]), timeout=90, interval=0.5)
    assert (retrieval["state"], retrieval["result"]["output"]["outcome"]) == ("SUCCEEDED", "BLOCKED_BY_POLICY")
    assert (check["state"], check["result"]["output"]["contacted"]) == ("SUCCEEDED", False)
    assert any("sourcify=BLOCKED_TERMS_UNVERIFIED" in g for g in retrieval["result"]["gaps"])
    assert any("nothing was contacted" in g for g in check["result"]["gaps"])
    acquisitions = analyst.client.get(f"/api/v1/contracts/{cid}/acquisitions").json()
    assert acquisitions[0]["job_id"] == jobs[0] and acquisitions[0]["snapshot_id"] is None


def test_cli_upload_and_show(
    ready: sessionmaker[Session], settings: Settings, make_user: Callable[[str], str], tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    monkeypatch.setattr("sentinel.cli.get_settings", lambda: settings)
    source = tmp_path / "input.json"
    source.write_text(json.dumps({"language": "Solidity", "sources": {"V.sol": {"content": "contract V {}"}}}), "utf-8")
    target = ["--chain", "1", "--address", to_checksum(random_address())]
    upload_args = [*target, "--standard-json", str(source), "--compiler-version", "0.8.20", "--contract-name", "V",
                   "--attestation", ATTEST, "--username"]  # fmt: skip
    assert cli.main(["contract-upload", *upload_args, make_user("viewer")]) == 1  # no permission: nothing registered
    assert cli.main(["contract-show", *target]) == 1
    assert cli.main(["contract-upload", *upload_args, make_user("analyst")]) == 0
    assert "readiness=READY" in capsys.readouterr().out
    assert cli.main(["contract-show", *target]) == 0
    assert "verification=MANUAL_SOURCE" in capsys.readouterr().out
