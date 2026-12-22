"""Unit tests for discovery building blocks. No database, no network.

Everything here runs on controlled in-memory inputs (fake transports, fixed fact lists). Nothing in this module is a
real blockchain observation.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import uuid
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr

from sentinel.chains.ethereum_lists import EthereumListsChainsProvider
from sentinel.core.config import get_settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import (
    _sponge_256,
    decode_address,
    decode_address_array,
    event_topic,
    keccak256,
    parse_address,
    selector,
    to_checksum,
)
from sentinel.discovery import confidence as conf
from sentinel.discovery.seeds import load_seeds
from sentinel.providers.catalog import load_provider_catalog
from sentinel.providers.jsonrpc import HttpReply, JsonRpcClient

REPO = Path(__file__).resolve().parents[2]
SEEDS = REPO / "config" / "discovery" / "seeds"
RULES = REPO / "config" / "discovery" / "confidence_rules.yaml"
CHAIN_DATA = REPO / "config" / "chains" / "ethereum-lists"


# --- keccak / EIP-55 / ABI -------------------------------------------------------------------------------------


def test_keccak_known_vectors() -> None:
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert event_topic("Transfer(address,address,uint256)").hex() == (
        "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    )
    assert selector("transfer(address,uint256)").hex() == "a9059cbb"
    assert selector("getAddressesProvidersList()").hex() == "365ccbbf"


@pytest.mark.parametrize("length", [0, 1, 135, 136, 137, 271, 272, 273, 1000])
def test_sponge_matches_stdlib_sha3_across_block_boundaries(length: int) -> None:
    data = bytes(range(256)) * 4
    assert _sponge_256(data[:length], 0x06) == hashlib.sha3_256(data[:length]).digest()


def test_eip55_checksum_and_validation() -> None:
    vector = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"  # EIP-55 specification test vector
    raw = parse_address(vector)
    assert to_checksum(raw) == vector
    assert parse_address(vector.lower()) == raw  # all-lowercase carries no checksum and is accepted
    with pytest.raises(SentinelError) as bad_case:
        parse_address(vector[:-1] + "D")
    assert bad_case.value.error_class is ErrorClass.INVALID_INPUT
    for invalid in ("0x1234", "5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0x" + "g" * 40):
        with pytest.raises(SentinelError):
            parse_address(invalid)


def _abi_address_array(addresses: list[bytes]) -> bytes:
    out = (32).to_bytes(32, "big") + len(addresses).to_bytes(32, "big")
    return out + b"".join(b"\x00" * 12 + a for a in addresses)


def test_abi_address_decoding_is_strict() -> None:
    a, b = bytes.fromhex("11" * 20), bytes.fromhex("22" * 20)
    assert decode_address_array(_abi_address_array([a, b])) == [a, b]
    assert decode_address(b"\x00" * 12 + a) == a
    with pytest.raises(SentinelError):
        decode_address(b"\x01" + b"\x00" * 11 + a)  # not left-padded
    with pytest.raises(SentinelError):
        decode_address_array((4096).to_bytes(32, "big"))  # offset outside data
    with pytest.raises(SentinelError):
        decode_address_array(_abi_address_array([a, b, a]), max_items=2)


# --- seeds -------------------------------------------------------------------------------------------------------


def test_real_seed_database_is_valid() -> None:
    seeds = load_seeds(SEEDS)
    assert {s.file.protocol.slug for s in seeds.seeds} == {"uniswap-v2", "uniswap-v3", "aave-v3"}
    assert seeds.view_selectors() == frozenset({bytes.fromhex("365ccbbf")})
    for loaded in seeds.seeds:
        for evidence in loaded.file.evidence.values():
            assert evidence.url.startswith("https://")


def _seed_copy(tmp_path: Path, name: str, mutate: Any) -> Path:
    import yaml

    target = tmp_path / "seeds"
    target.mkdir()
    data = yaml.safe_load((SEEDS / name).read_text(encoding="utf-8"))
    mutate(data)
    (target / name).write_text(yaml.safe_dump(data), encoding="utf-8")
    return target


@pytest.mark.parametrize(
    ("mutate", "needle"),
    [
        (lambda d: d["deployments"][0]["contracts"][0].update(address="0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6F"),
         "checksum"),
        (lambda d: d["deployments"][0]["contracts"][0].update(evidence=["no-such-key"]), "unknown evidence"),
        (lambda d: next(iter(d["evidence"].values())).update(url="http://example.org/x"), "evidence"),
        (lambda d: d["deployments"].append(dict(d["deployments"][0])), "duplicate chain_id"),
        (lambda d: d["deployments"][0]["factories"][0].update(event="P(address indexed a)"), "signature"),
    ],
)  # fmt: skip
def test_invalid_seed_files_are_rejected(tmp_path: Path, mutate: Any, needle: str) -> None:
    directory = _seed_copy(tmp_path, "uniswap-v2.yaml", mutate)
    with pytest.raises(SentinelError) as exc:
        load_seeds(directory)
    assert exc.value.error_class is ErrorClass.INVALID_INPUT


def test_registry_getters_must_take_no_arguments(tmp_path: Path) -> None:
    directory = _seed_copy(
        tmp_path, "aave-v3.yaml", lambda d: d["deployments"][0]["registries"][0].update(getter="get(uint256)")
    )
    with pytest.raises(SentinelError):
        load_seeds(directory)


# --- confidence and eligibility ------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def rules() -> conf.ConfidenceRules:
    return conf.load_rules(RULES)


def fact(evidence_type: str, *, source: str = "data:a", method: str = "seed", mode: str = "commercial",
         claim: dict[str, Any] | None = None, retracted: bool = False) -> conf.Fact:  # fmt: skip
    return conf.Fact(uuid.uuid4(), evidence_type, method, source, mode, claim or {}, retracted)


def test_confidence_levels_follow_the_rule_table(rules: conf.ConfidenceRules) -> None:
    official = conf.score([fact("official_docs")], rules)
    assert (official.level, official.score) == ("HIGH", 80)
    assert conf.review_status("candidate", official, rules) == "auto_accepted"
    seed = conf.score([fact("seed")], rules)
    assert (seed.level, seed.score) == ("MEDIUM", 55)
    assert conf.review_status("candidate", seed, rules) == "candidate"
    assert conf.score([fact("event_heuristic")], rules).level == "LOW"
    assert conf.score([], rules).level == "LOW"


def test_independent_sources_corroborate_but_ai_never_does(rules: conf.ConfidenceRules) -> None:
    two = conf.score([fact("seed"), fact("operator_assertion", source="data:b", method="operator_target")], rules)
    assert (two.level, two.score) == ("MEDIUM", 65)
    ai_only = conf.score([fact("ai_suggestion", source=f"ai:{i}", method="metadata") for i in range(5)], rules)
    assert ai_only.level == "LOW" and ai_only.score <= 30
    with_ai = conf.score([fact("seed"), fact("ai_suggestion", source="ai:x", method="metadata")], rules)
    assert with_ai.score == 55  # the AI suggestion adds nothing
    same_source_twice = conf.score([fact("seed"), fact("seed")], rules)
    assert same_source_twice.score == 55


def test_retracted_evidence_is_ignored_and_missing_code_conflicts(rules: conf.ConfidenceRules) -> None:
    retracted = conf.score([fact("official_factory", method="factory", retracted=True)], rules)
    assert retracted.level == "LOW" and retracted.score == 0
    assert retracted.basis["ignored_retracted"]
    conflict = conf.score(
        [fact("official_docs"), fact("onchain_code", source="data:rpc", method="event_index",
                                     claim={"code_present": False})],
        rules,
    )  # fmt: skip
    assert conflict.level == "CONFLICT"
    assert conf.review_status("auto_accepted", conflict, rules) == "conflict"
    code_ok = conf.score(
        [fact("seed"), fact("onchain_code", source="data:rpc", method="event_index", claim={"code_present": True})],
        rules,
    )
    assert code_ok.score == 65  # code presence corroborates but cannot establish on its own
    assert conf.score([fact("onchain_code", claim={"code_present": True})], rules).score == 0


def test_scoring_is_deterministic_and_explains_itself(rules: conf.ConfidenceRules) -> None:
    facts = [fact("seed"), fact("official_registry", source="data:rpc", method="registry")]
    first, second = conf.score(facts, rules), conf.score(facts, rules)
    assert first == second
    assert first.basis["rules_revision"] == rules.revision
    assert {str(f.id) for f in facts} == set(first.basis["observation_ids"])


def test_human_decisions_are_never_overridden(rules: conf.ConfidenceRules) -> None:
    low = conf.score([fact("event_heuristic")], rules)
    assert conf.review_status("confirmed", low, rules) == "confirmed"
    assert conf.review_status("rejected", conf.score([fact("official_docs")], rules), rules) == "rejected"


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"review": "rejected", "level": "HIGH"}, "EXCLUDED"),
        ({"review": "auto_accepted", "level": "HIGH", "chain_enabled": False}, "CHAIN_DISABLED"),
        ({"review": "auto_accepted", "level": "HIGH", "contract_kind": "not_deployed"}, "NOT_A_CONTRACT"),
        ({"review": "conflict", "level": "CONFLICT"}, "NEEDS_REVIEW"),
        ({"review": "auto_accepted", "level": "HIGH", "usage_modes": {"evaluation"}}, "EVALUATION_ONLY"),
        ({"review": "auto_accepted", "level": "HIGH"}, "ELIGIBLE"),
        ({"review": "confirmed", "level": "LOW"}, "ELIGIBLE"),
        ({"review": "candidate", "level": "MEDIUM"}, "NEEDS_REVIEW"),
        ({"review": "candidate", "level": "LOW"}, "INSUFFICIENT_EVIDENCE"),
    ],
)
def test_research_eligibility_order(kwargs: dict[str, Any], expected: str) -> None:
    args = {"chain_enabled": True, "contract_kind": "unknown", "usage_modes": {"commercial"}, **kwargs}
    assert conf.eligibility(**args)[0] == expected


# --- JSON-RPC client: allowlist before I/O, error classification, secrecy --------------------------------------


class FakeTransport:
    def __init__(self, replies: list[HttpReply] | None = None) -> None:
        self.replies = list(replies or [])
        self.requests: list[dict[str, Any]] = []

    def post(self, url: str, body: bytes, *, timeout: float, max_bytes: int, user_agent: str) -> HttpReply:
        request = json.loads(body)
        self.requests.append(request)
        if self.replies:
            reply = self.replies.pop(0)
            if reply.body == b"__echo__":
                return HttpReply(200, {}, json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": "0x1"}).encode())
            return reply
        return HttpReply(200, {}, json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": "0x1"}).encode())


class FakeAccounting:
    def __init__(self) -> None:
        self.before = 0
        self.recorded: list[ErrorClass | None] = []

    def before_call(self, provider_id: str) -> None:
        self.before += 1

    def record(self, provider_id: str, **kwargs: Any) -> uuid.UUID:
        self.recorded.append(kwargs["error_class"])
        return uuid.uuid4()


SECRET_URL = "https://rpc.example.invalid/v1/SECRET-TOKEN-123"


def client(transport: FakeTransport, accounting: FakeAccounting, **kwargs: Any) -> JsonRpcClient:
    return JsonRpcClient(provider_id="p", url=SecretStr(SECRET_URL), accounting=accounting, timeout_s=5,
                         max_response_bytes=kwargs.pop("max_bytes", 4096), rate_limit_per_sec=1000,
                         user_agent="test", transport=transport, **kwargs)  # fmt: skip


@pytest.mark.parametrize(
    ("method", "params"),
    [
        ("eth_sendRawTransaction", ["0x00"]),
        ("eth_sendTransaction", [{}]),
        ("eth_sign", ["0x" + "11" * 20, "0x00"]),
        ("personal_unlockAccount", []),
        ("debug_traceTransaction", ["0x00"]),
        ("eth_call", [{"to": "0x" + "11" * 20, "data": "0x365ccbbf", "from": "0x" + "22" * 20}, "latest"]),
        ("eth_call", [{"to": "0x" + "11" * 20, "data": "0xa9059cbb" + "00" * 64}, "latest"]),
        ("eth_call", [{"to": "0x" + "11" * 20, "data": "0x365ccbbf"}, "latest", {"0x00": {}}]),
    ],
)
def test_write_and_unlisted_methods_are_refused_before_any_io(method: str, params: list[Any]) -> None:
    transport, accounting = FakeTransport(), FakeAccounting()
    rpc = client(transport, accounting, allowed_call_selectors=frozenset({bytes.fromhex("365ccbbf")}))
    with pytest.raises(SentinelError) as exc:
        rpc.call(method, params)
    assert exc.value.error_class is ErrorClass.POLICY_BLOCKED
    assert transport.requests == [] and accounting.before == 0


def test_view_call_with_a_seeded_selector_is_allowed() -> None:
    transport, accounting = FakeTransport(), FakeAccounting()
    rpc = client(transport, accounting, allowed_call_selectors=frozenset({bytes.fromhex("365ccbbf")}))
    assert rpc.call("eth_call", [{"to": "0x" + "11" * 20, "data": "0x365ccbbf"}, "0x10"]) == "0x1"
    assert transport.requests[0]["method"] == "eth_call" and accounting.recorded == [None]


@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        (HttpReply(429, {"retry-after": "7"}, b""), ErrorClass.RATE_LIMITED),
        (HttpReply(503, {}, b"busy"), ErrorClass.TRANSIENT),
        (HttpReply(401, {}, b""), ErrorClass.AUTH_FAILED),
        (HttpReply(302, {"location": "https://elsewhere.invalid/"}, b""), ErrorClass.INVALID_RESPONSE),
        (HttpReply(200, {}, b"not json"), ErrorClass.INVALID_RESPONSE),
        (HttpReply(200, {}, b'{"jsonrpc":"2.0","id":999,"result":"0x1"}'), ErrorClass.INVALID_RESPONSE),
        (HttpReply(200, {}, b'{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"limit"}}'),
         ErrorClass.RATE_LIMITED),
        (HttpReply(200, {}, b"x" * 5000), ErrorClass.INVALID_RESPONSE),
    ],
)  # fmt: skip
def test_provider_failures_are_classified(reply: HttpReply, expected: ErrorClass) -> None:
    transport, accounting = FakeTransport([reply]), FakeAccounting()
    with pytest.raises(SentinelError) as exc:
        client(transport, accounting).call("eth_blockNumber", [])
    assert exc.value.error_class is expected
    assert accounting.recorded == [expected]
    if reply.status == 429:
        assert exc.value.retry_after_s == 7.0
    assert "SECRET-TOKEN" not in exc.value.safe_message and "rpc.example" not in exc.value.safe_message


def test_endpoint_secret_never_appears_in_representations() -> None:
    rpc = client(FakeTransport(), FakeAccounting())
    assert "SECRET-TOKEN" not in repr(vars(rpc))


def test_per_run_call_budget_is_enforced() -> None:
    transport, accounting = FakeTransport(), FakeAccounting()
    rpc = client(transport, accounting, max_calls=2)
    rpc.call("eth_blockNumber", [])
    rpc.call("eth_blockNumber", [])
    with pytest.raises(SentinelError) as exc:
        rpc.call("eth_blockNumber", [])
    assert exc.value.error_class is ErrorClass.BUDGET_EXHAUSTED
    assert len(transport.requests) == 2


# --- provider catalog and chain data -------------------------------------------------------------------------


def test_real_provider_catalog_is_valid_and_has_no_inline_credentials() -> None:
    catalog = load_provider_catalog(REPO / "config" / "providers.yaml")
    ids = {p.id for p in catalog.providers}
    assert {"ethereum_lists_chains", "sentinel_seeds", "rpc_ethereum_selfhosted", "defillama"} <= ids
    defillama = catalog.get("defillama")
    assert defillama is not None and defillama.enabled and defillama.adapter == "defillama"
    assert defillama.base_url == "https://api.llama.fi" and not defillama.secret_refs and not defillama.url_secret_ref
    assert defillama.retention_class == "no_store" and defillama.rate_limit_per_sec <= 0.2
    publicnode = catalog.get("rpc_ethereum_publicnode")
    assert publicnode is not None and publicnode.enabled  # authorised by the operator on 2026-12-15
    for provider in catalog.providers:
        if provider.adapter == "jsonrpc" and provider.base_url is not None:
            # a credential-free public endpoint (no key, no query string); keyed endpoints come only from secrets
            assert provider.base_url.startswith("https://") and "@" not in provider.base_url
            assert "?" not in provider.base_url and provider.id == "rpc_ethereum_publicnode"
        if provider.adapter == "jsonrpc" and provider.base_url is None:
            assert provider.url_secret_ref and provider.chain_id


@pytest.mark.parametrize(
    "bad",
    [
        "schema_version: 1\nproviders:\n  - {id: a1, adapter: jsonrpc, capabilities: [rpc], component_id: x:y, "
        "url_secret_ref: a_url}\n",
        "schema_version: 1\nproviders:\n  - {id: a1, adapter: jsonrpc, capabilities: [rpc], component_id: x:y, "
        "chain_id: 1, base_url: 'https://user:pw@host/'}\n",
        "schema_version: 1\nproviders:\n  - {id: a1, adapter: sentinel_seeds, capabilities: [protocol_seed], "
        "component_id: x:y}\n  - {id: a1, adapter: sentinel_seeds, capabilities: [protocol_seed], component_id: x:y}\n",
        "schema_version: 1\nproviders:\n  - {id: a1, adapter: magic, capabilities: [rpc], component_id: x:y}\n",
    ],
)
def test_invalid_provider_catalogs_are_rejected(tmp_path: Path, bad: str) -> None:
    path = tmp_path / "providers.yaml"
    path.write_text(bad, encoding="utf-8")
    with pytest.raises(SentinelError):
        load_provider_catalog(path)


def test_chain_data_loads_from_the_pinned_manifest_without_rpc_urls() -> None:
    dataset = EthereumListsChainsProvider(CHAIN_DATA).load()
    assert len(dataset.revision) == 40
    by_id = {r.chain_id: r for r in dataset.records}
    assert len(by_id) == 18 and {1, 11155111} <= set(by_id)
    assert by_id[1].native_currency_symbol == "ETH" and not by_id[1].is_testnet
    assert by_id[11155111].is_testnet
    for record in dataset.records:
        assert "rpc" not in record.extras
        assert record.extras["listed_public_rpc_count"] >= 0
    for path in CHAIN_DATA.glob("*.json"):
        assert '"rpc"' not in path.read_text(encoding="utf-8")  # endpoints (some with API keys) are not vendored
        assert all(e["url"].startswith("https://") for e in record.extras.get("explorers", []))


def test_tampered_or_unlisted_chain_files_are_rejected(tmp_path: Path) -> None:
    copy = tmp_path / "chains"
    shutil.copytree(CHAIN_DATA, copy)
    target = copy / "eip155-1.json"
    target.write_bytes(target.read_bytes().replace(b"Ether", b"Ethez", 1))
    with pytest.raises(SentinelError) as tampered:
        EthereumListsChainsProvider(copy).load()
    assert "hash" in tampered.value.safe_message
    shutil.rmtree(copy)
    shutil.copytree(CHAIN_DATA, copy)
    (copy / "eip155-999999.json").write_text("{}", encoding="utf-8")
    with pytest.raises(SentinelError):
        EthereumListsChainsProvider(copy).load()
    (copy / "eip155-999999.json").unlink()
    with_rpc = copy / "eip155-1.json"
    record = json.loads(with_rpc.read_text(encoding="utf-8"))
    record["rpc"] = ["https://rpc.example.invalid/KEY"]
    with_rpc.write_text(json.dumps(record), encoding="utf-8")
    manifest_path = copy / "SOURCE.yaml"
    manifest = manifest_path.read_text(encoding="utf-8")
    old_hash = hashlib.sha256((CHAIN_DATA / "eip155-1.json").read_bytes()).hexdigest()
    manifest_path.write_text(
        manifest.replace(old_hash, hashlib.sha256(with_rpc.read_bytes()).hexdigest()), encoding="utf-8"
    )
    with pytest.raises(SentinelError) as rpc_listed:
        EthereumListsChainsProvider(copy).load()
    assert "RPC endpoint" in rpc_listed.value.safe_message
    shutil.rmtree(copy)
    shutil.copytree(CHAIN_DATA, copy)
    (copy / "LICENSE").unlink()
    with pytest.raises(SentinelError) as no_licence:
        EthereumListsChainsProvider(copy).load()
    assert no_licence.value.error_class is ErrorClass.NOT_CONFIGURED


def test_default_settings_point_at_the_vendored_discovery_config() -> None:
    settings = get_settings()
    assert settings.chain_data_dir.resolve() == CHAIN_DATA.resolve()
    assert settings.seeds_dir.resolve() == SEEDS.resolve()
    assert "read-only" in settings.rpc_user_agent
