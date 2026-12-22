"""Unit tests: bytecode metadata, proxy patterns, ABI, source bundles, Sourcify client (no network, no DB)."""

from __future__ import annotations

import json
import time
import uuid
from typing import Any

import pytest

from sentinel.contracts import bytecode as bc
from sentinel.contracts.abi import parse_abi
from sentinel.contracts.service import _addresses, _compiler_mismatch
from sentinel.contracts.sources import (
    MAX_FILE_BYTES,
    build_bundle,
    declares_contract,
    dependency_graph,
    file_diff,
    from_standard_json,
    normalize_path,
    strip_comments,
)
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.providers.jsonrpc import HttpReply
from sentinel.providers.sourcify import SourcifyClient

# Synthetic solc 0.8.7 trailer: {"ipfs": multihash(0x1220 + 32 bytes), "solc": 0x000807} + 2-byte length (0x33).
TRAILER = bytes.fromhex("a2646970667358221220" + "5a" * 32 + "64736f6c63430008070033")
TARGET = bytes.fromhex("11" * 20)


# --- bytecode ----------


def test_proxy_slots_match_the_published_eip_constants() -> None:
    assert bc.EIP1967_IMPLEMENTATION_SLOT.hex() == "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
    assert bc.EIP1967_ADMIN_SLOT.hex() == "b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
    assert bc.EIP1967_BEACON_SLOT.hex() == "a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
    assert bc.EIP1822_PROXIABLE_SLOT.hex() == "c5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7"
    assert bc.BEACON_IMPLEMENTATION_SELECTOR.hex() == "5c60da1b"


def test_cbor_metadata_is_decoded_from_the_runtime_trailer() -> None:
    metadata = bc.cbor_metadata(b"\x60\x80\x60\x40" + TRAILER)
    assert metadata is not None
    assert metadata.solc_version == "0.8.7"
    assert metadata.ipfs is not None
    assert metadata.ipfs.hex().startswith("1220") and metadata.metadata_hash == metadata.ipfs
    assert metadata.ipfs_cid is not None
    assert metadata.ipfs_cid.startswith("Qm") and len(metadata.ipfs_cid) == 46


@pytest.mark.parametrize(
    "code",
    [
        b"",
        b"\x60\x80",
        b"\x00" * 64,
        TRAILER[:-2] + b"\xff\xff",  # length beyond the code
        TRAILER[10:],  # truncated map
        b"\xa1\x61a\x01\x00\x04",  # valid CBOR map, not compiler metadata
        b"\xa1" * 40 + b"\x00\x28",  # nested garbage
    ],
)
def test_malformed_metadata_is_ignored_not_raised(code: bytes) -> None:
    assert bc.cbor_metadata(code) is None


def test_minimal_proxy_detection_needs_the_exact_pattern() -> None:
    code = bytes.fromhex("363d3d373d3d3d363d73") + TARGET + bytes.fromhex("5af43d82803e903d91602b57fd5bf3")
    push0 = bytes.fromhex("365f5f375f5f365f73") + TARGET + bytes.fromhex("5af43d5f5f3e5f3d91602a57fd5bf3")
    assert bc.minimal_proxy_target(code) == TARGET
    assert bc.minimal_proxy_target(push0) == TARGET
    assert bc.minimal_proxy_target(code + b"\x00") is None
    assert bc.minimal_proxy_target(code[:-1] + b"\x00") is None


def test_slot_address_rejects_zero_and_non_address_words() -> None:
    assert bc.slot_address(b"\x00" * 12 + TARGET) == TARGET
    assert bc.slot_address(b"\x00" * 32) is None
    assert bc.slot_address(b"\x01" + b"\x00" * 11 + TARGET) is None
    assert bc.slot_address(TARGET) is None


# --- ABI ----------


def test_abi_selectors_topics_tuples_and_mutability() -> None:
    _, summary = parse_abi(
        [
            {"type": "function", "name": "transfer", "stateMutability": "nonpayable", "outputs": [{"type": "bool"}],
             "inputs": [{"type": "address"}, {"type": "uint"}]},  # alias uint -> uint256
            {"type": "function", "name": "quote", "stateMutability": "view", "outputs": [],
             "inputs": [{"type": "tuple[]", "components": [{"type": "address"}, {"type": "uint24[2]"}]}]},
            {"type": "event", "name": "Transfer",
             "inputs": [{"type": "address"}, {"type": "address"}, {"type": "uint256"}]},
            {"type": "event", "name": "Hidden", "anonymous": True, "inputs": []},
            {"type": "error", "name": "Denied", "inputs": []},
            {"type": "receive", "stateMutability": "payable"},
        ]
    )  # fmt: skip
    data = summary.as_dict()
    transfer, quote = data["functions"]
    assert (transfer["signature"], transfer["selector"]) == ("transfer(address,uint256)", "0xa9059cbb")
    assert quote["signature"] == "quote((address,uint24[2])[])"
    assert data["events"][0]["selector"] == "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
    assert data["events"][1]["selector"] is None  # anonymous events have no topic
    assert (data["state_changing_functions"], data["read_only_functions"], data["has_receive"]) == (1, 1, True)


@pytest.mark.parametrize(
    "abi",
    [
        "{not json",
        {"type": "function"},
        [{"type": "function", "name": "bad name", "inputs": []}],
        [{"type": "function", "name": "f", "inputs": [{"type": "uint7"}]}],
        [{"type": "function", "name": "f", "inputs": [{"type": "tuple"}]}],
        [{"type": "selfdestruct"}],
        [{"type": "function", "name": "f", "stateMutability": "root", "inputs": []}],
        ["f()"],
    ],
)
def test_invalid_abis_are_rejected(abi: Any) -> None:
    with pytest.raises(SentinelError) as exc:
        parse_abi(abi)
    assert exc.value.error_class is ErrorClass.INVALID_INPUT


# --- source bundles ----------


@pytest.mark.parametrize(
    "path", ["/etc/passwd", "../x.sol", "a/../../x.sol", "C:\\x.sol", "..\\x.sol", "a\x00.sol", "", "a\nb.sol", "."]
)
def test_unsafe_paths_are_rejected(path: str) -> None:
    with pytest.raises(SentinelError):
        normalize_path(path)


def test_paths_are_normalized() -> None:
    assert normalize_path("contracts\\a/./b/../Token.sol") == "contracts/a/Token.sol"
    assert normalize_path("@openzeppelin/contracts/IERC20.sol") == "@openzeppelin/contracts/IERC20.sol"


def _bundle(files: dict[str, str], **kw: Any) -> Any:
    defaults = {"language": "Solidity", "compiler_version": "0.8.20", "settings": None, "contract_name": None}
    return build_bundle(list(files.items()), **{**defaults, **kw})


@pytest.mark.parametrize(
    ("files", "settings"),
    [
        ([], None),
        ([("a.sol", b"\xff\xfe")], None),
        ([("a.sol", b"a\x00b")], None),
        ([("a.sol", "\ud800")], None),
        ([("a.sol", "x"), ("./a.sol", "y")], None),
        ([("a.sol", "x" * (MAX_FILE_BYTES + 1))], None),
        ([("a.sol", "x")], {"k": "\x00"}),
        ([("a.sol", "x")], {"k": "\ud800"}),
        ([("a.sol", "x")], {"k": float("nan")}),
        ([("a.sol", "x")], {"k": "y" * 300_000}),
    ],
)
def test_unsafe_bundles_are_rejected(files: Any, settings: Any) -> None:
    with pytest.raises(SentinelError) as exc:
        build_bundle(files, language="Solidity", compiler_version="0.8.20", settings=settings)
    assert exc.value.error_class is ErrorClass.INVALID_INPUT


def test_bundle_hash_covers_files_compiler_and_settings_but_not_file_order() -> None:
    one = _bundle({"a.sol": "A", "b.sol": "B"})
    assert one.bundle_sha256() == _bundle({"b.sol": "B", "a.sol": "A"}).bundle_sha256()
    assert one.bundle_sha256() != _bundle({"a.sol": "A", "b.sol": "C"}).bundle_sha256()
    assert one.bundle_sha256() != _bundle({"a.sol": "A", "b.sol": "B"}, compiler_version="0.8.21").bundle_sha256()
    assert one.bundle_sha256() != _bundle({"a.sol": "A", "b.sol": "B"}, settings={"viaIR": True}).bundle_sha256()


def test_dependency_graph_resolves_imports_remappings_packages_and_libraries() -> None:
    bundle = _bundle(
        {
            "src/Vault.sol": (
                "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"
                'import {IERC20} from "@oz/token/IERC20.sol";\nimport "./lib/Math.sol";\n'
                'import * as H from "https://example.invalid/Help.sol";\n'
                '// import "./Commented.sol";\n/* import "./Blocked.sol"; contract Ghost {} */\ncontract Vault {}\n'
            ),
            "src/lib/Math.sol": "library Math {}",
            "lib/openzeppelin-contracts/token/IERC20.sol": "interface IERC20 {}",
        },
        settings={
            "remappings": ["@oz/=lib/openzeppelin-contracts/"],
            "libraries": {"src/lib/Math.sol": {"Math": "0x" + "22" * 20}},
        },
        contract_name="src/Vault.sol:Vault",
    )
    graph = dependency_graph(bundle)
    vault = graph["files"]["src/Vault.sol"]
    assert vault["imports"] == ["lib/openzeppelin-contracts/token/IERC20.sol", "src/lib/Math.sol"]
    assert graph["unresolved_imports"] == ["https://example.invalid/Help.sol"]  # reported, never fetched
    assert (vault["spdx"], vault["pragma"], vault["declares"]) == ("MIT", "^0.8.20", ["Vault"])
    assert graph["external_packages"] == {"openzeppelin-contracts": 1}
    assert graph["linked_libraries"] == {"src/lib/Math.sol:Math": "0x" + "22" * 20}
    assert graph["entry_points"] == ["src/Vault.sol"]
    assert declares_contract(graph, "Vault", "src/Vault.sol:Vault")
    assert not declares_contract(graph, "Ghost", None)


def test_static_parsing_is_linear_on_hostile_input() -> None:
    hostile = [
        "/*" * 400_000,
        "import {" * 120_000,
        "import " + "a" * 900_000,
        '"' * 900_000,
        "import " + " " * 900_000,
    ]
    started = time.perf_counter()
    for text in hostile:
        dependency_graph(_bundle({"a.sol": text}))
    assert time.perf_counter() - started < 15
    assert strip_comments('a "//x" // y\nb /* z */ c') == 'a "//x" \nb   c'


def test_standard_json_needs_inline_content_and_drops_output_selection() -> None:
    data = {"language": "Solidity", "sources": {"a.sol": {"content": "contract A {}"}},
            "settings": {"optimizer": {"enabled": True}, "outputSelection": {"*": {}}}}  # fmt: skip
    bundle = from_standard_json(data, compiler_version="v0.8.20+commit.a1b79de6", contract_name="a.sol:A")
    assert bundle.settings == {"optimizer": {"enabled": True}} and bundle.fully_qualified_name == "a.sol:A"
    with pytest.raises(SentinelError, match="never fetched"):
        from_standard_json({"sources": {"a.sol": {"urls": ["https://x"]}}}, compiler_version=None, contract_name=None)
    with pytest.raises(SentinelError, match="not in the bundle"):
        from_standard_json(data, compiler_version=None, contract_name="b.sol:A")


def test_file_diff() -> None:
    diff = file_diff({"a": b"1", "b": b"2", "c": b"3"}, {"a": b"1", "b": b"9", "d": b"4"})
    assert diff == {"added": ["d"], "removed": ["c"], "modified": ["b"], "unchanged": 1}


def test_compiler_mismatch_only_uses_comparable_onchain_versions() -> None:
    assert _compiler_mismatch("solc 0.8.7", "v0.8.20+commit.a1b79de6") is not None
    assert _compiler_mismatch("solc 0.8.20", "0.8.20+commit.a1b79de6") is None
    assert _compiler_mismatch("solidity 0.8.7", "0.8.20") is None  # a declared hint is not on-chain evidence
    assert _compiler_mismatch(None, "0.8.20") is None


def test_provider_address_lists_keep_valid_addresses_only() -> None:
    assert _addresses([{"address": "0x" + "11" * 20}, "0x12", None, {"address": 5}]) == ["0x" + "11" * 20]
    assert _addresses("x") == []


# --- Sourcify client (synthetic replies in the documented v2 shape) ----------


class Ledger:
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    def before_call(self, provider_id: str) -> None:
        return None

    def record(self, provider_id: str, **kw: Any) -> uuid.UUID | None:
        self.records.append(kw)
        return None


class FakeGet:
    def __init__(self, *replies: HttpReply) -> None:
        self.replies, self.urls = list(replies), list[str]()

    def get(self, url: str, *, timeout: float, max_bytes: int, user_agent: str) -> HttpReply:
        self.urls.append(url)
        return self.replies.pop(0)


def sourcify(*replies: HttpReply, **kw: Any) -> tuple[SourcifyClient, FakeGet, Ledger, list[float]]:
    fake, ledger, sleeps = FakeGet(*replies), Ledger(), list[float]()
    options = {"base_url": "https://sourcify.dev/server", "max_response_bytes": 100_000, **kw}
    client = SourcifyClient(provider_id="sourcify", accounting=ledger, timeout_s=5, rate_limit_per_sec=1000,
                            user_agent="t", transport=fake, sleep=sleeps.append, **options)  # fmt: skip
    return client, fake, ledger, sleeps


def test_sourcify_lookup_parses_a_verified_contract() -> None:
    body = {"match": "exact_match", "sources": {"a.sol": {"content": "contract A {}"}}, "abi": [],
            "compilation": {"language": "Solidity", "compilerVersion": "0.8.7+commit.e28d00a7", "name": "A",
                            "fullyQualifiedName": "a.sol:A", "compilerSettings": {"viaIR": True}}}  # fmt: skip
    client, fake, ledger, _ = sourcify(HttpReply(200, {}, json.dumps(body).encode()))
    found = client.lookup(1, TARGET)
    assert found is not None
    assert (found.match, found.compiler_version, found.sources) == (
        "exact_match", "0.8.7+commit.e28d00a7", {"a.sol": "contract A {}"},
    )  # fmt: skip
    assert fake.urls[0].startswith("https://sourcify.dev/server/v2/contract/1/0x1111")
    assert ledger.records[0]["error_class"] is None


def test_sourcify_unverified_errors_and_retries() -> None:
    client, _, ledger, _ = sourcify(HttpReply(404, {}, b"{}"))
    assert client.lookup(1, TARGET) is None  # 404 = not verified, not an error
    assert ledger.records[0]["error_class"] is None
    client, fake, _, sleeps = sourcify(HttpReply(429, {"retry-after": "3"}, b""), HttpReply(404, {}, b"{}"))
    assert client.lookup(1, TARGET) is None
    assert len(fake.urls) == 2 and 3.0 in sleeps
    for reply, expected in (
        (HttpReply(400, {}, b""), ErrorClass.INVALID_INPUT),
        (HttpReply(200, {}, b"<html>"), ErrorClass.INVALID_RESPONSE),
        (HttpReply(200, {}, b"[]"), ErrorClass.INVALID_RESPONSE),
        (HttpReply(200, {}, b'{"match": "match", "sources": {}}'), ErrorClass.INVALID_RESPONSE),
        (HttpReply(200, {}, b" " * 100_001), ErrorClass.INVALID_RESPONSE),
    ):
        client, fake, _, _ = sourcify(reply)
        with pytest.raises(SentinelError) as exc:
            client.lookup(1, TARGET)
        assert exc.value.error_class is expected
        assert len(fake.urls) == 1
    with pytest.raises(SentinelError) as exc:
        sourcify(base_url="https://sourcify.dev.example.invalid/server")
    assert exc.value.error_class is ErrorClass.POLICY_BLOCKED
