"""Clients and selection for the search for small projects (ADR-047), without network and database.

The replies are synthetic, in the shapes that the documentation and a look at the live services showed on 2026-12-22.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest
from pydantic import SecretStr

from sentinel.contracts.sources import normalize_path
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import parse_address, to_checksum
from sentinel.discovery.small_projects import find_addresses, select
from sentinel.providers.coingecko import CoinGeckoClient
from sentinel.providers.defillama import LlamaProtocol
from sentinel.providers.etherscan import MAX_EVENT_PAGES, EtherscanClient, public_url
from sentinel.providers.jsonrpc import HttpReply
from sentinel.providers.llama_adapters import REPOSITORY, LlamaAdaptersClient, adapter_path
from sentinel.providers.rest import RestClient

KEY = "ABCDEFGHIJ1234567890ABCDEFGHIJ1234"
A, B, C = ("0x" + d * 40 for d in "abc")
WETH = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"


class Ledger:
    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    def before_call(self, provider_id: str) -> None:
        return None

    def record(self, provider_id: str, **kw: Any) -> uuid.UUID | None:
        self.records.append({name: value for name, value in kw.items() if name != "body"})  # only counted, not kept
        return None


class Replies:
    def __init__(self, *replies: HttpReply | Any) -> None:
        self.replies, self.urls = list(replies), list[str]()

    def get(self, url: str, *, timeout: float, max_bytes: int, user_agent: str) -> HttpReply:
        self.urls.append(url)
        reply = self.replies.pop(0)
        if isinstance(reply, HttpReply):
            return reply
        return HttpReply(200, {}, reply.encode() if isinstance(reply, str) else json.dumps(reply).encode())


def rest(*replies: Any, **kw: Any) -> tuple[RestClient, Replies, Ledger, list[float]]:
    fake, ledger, sleeps = Replies(*replies), Ledger(), list[float]()
    options = {"max_response_bytes": 100_000, **kw}
    client = RestClient(name="Test", provider_id="p", accounting=ledger, timeout_s=5, rate_limit_per_sec=1e6,
                        user_agent="t", transport=fake, sleep=sleeps.append, **options)  # fmt: skip
    return client, fake, ledger, sleeps


# --- shared client ----------------------------------------------------------------------------------------------------


def test_rest_client_retries_what_passes_and_nothing_else() -> None:
    client, fake, ledger, sleeps = rest(HttpReply(429, {"retry-after": "7"}, b""), HttpReply(502, {}, b""), "fine")
    assert client.get("https://x.test/a", label="a", parse=bytes.decode) == "fine"
    assert sleeps[0] == 7 and len(fake.urls) == 3
    assert [r["error_class"] for r in ledger.records] == [ErrorClass.RATE_LIMITED, ErrorClass.TRANSIENT, None]

    for reply, expected in (
        (HttpReply(403, {}, b""), ErrorClass.AUTH_FAILED),
        (HttpReply(302, {}, b""), ErrorClass.INVALID_RESPONSE),
        (HttpReply(200, {}, b"x" * 11), ErrorClass.INVALID_RESPONSE),
    ):
        client, fake, _, _ = rest(reply, max_response_bytes=10)
        with pytest.raises(SentinelError) as caught:
            client.get("https://x.test/a", label="a", parse=bytes.decode)
        assert caught.value.error_class is expected and len(fake.urls) == 1

    client, _, _, _ = rest(HttpReply(404, {}, b""), max_calls=1)
    assert client.get("https://x.test/a", label="a", parse=bytes.decode) is None
    with pytest.raises(SentinelError) as caught:
        client.get("https://x.test/a", label="a", parse=bytes.decode)
    assert caught.value.error_class is ErrorClass.BUDGET_EXHAUSTED


# --- Etherscan --------------------------------------------------------------------------------------------------------


def etherscan(*replies: Any) -> tuple[EtherscanClient, Replies, Ledger]:
    client, fake, ledger, _ = rest(*replies)
    return EtherscanClient(client, SecretStr(KEY)), fake, ledger


def item(source: str, **changes: str) -> dict[str, Any]:
    fields = {
        "SourceCode": source, "ABI": '[{"type":"function","name":"pay"}]', "ContractName": "Vault",
        "CompilerVersion": "v0.8.26+commit.8a97fa7a", "OptimizationUsed": "1", "Runs": "200", "EVMVersion": "Default",
        "Library": "", "ContractFileName": "", "Proxy": "0", "Implementation": "", **changes,
    }  # fmt: skip
    return {"status": "1", "message": "OK", "result": [fields]}


def test_etherscan_reads_one_plain_file() -> None:
    reply = item("contract Vault {}", EVMVersion="Paris", Library="Math:" + "ab" * 20)
    client, fake, ledger = etherscan(reply)
    found = client.lookup(8453, parse_address(A))
    assert found is not None
    assert (found.match, found.language, found.compiler_version) == ("match", "Solidity", "v0.8.26+commit.8a97fa7a")
    assert found.sources == {"Vault.sol": "contract Vault {}"} and found.contract_name == "Vault"
    assert found.compiler_settings == {
        "optimizer": {"enabled": True, "runs": 200}, "evmVersion": "paris",
        "libraries": {"Vault.sol": {"Math": "0x" + "ab" * 20}},
    }  # fmt: skip
    assert found.abi == [{"type": "function", "name": "pay"}] and found.proxy is None
    assert "chainid=8453" in fake.urls[0] and f"apikey={KEY}" in fake.urls[0]
    assert KEY not in repr(ledger.records) and KEY not in public_url(8453, parse_address(A))


def test_etherscan_reads_standard_json_and_file_maps() -> None:
    standard = {"language": "Solidity", "sources": {"src/V.sol": {"content": "contract Vault {}"}},
                "settings": {"viaIR": True, "outputSelection": {"*": {}}}}  # fmt: skip
    client, _, _ = etherscan(
        item("{" + json.dumps(standard) + "}", ContractName="src/V.sol:Vault"),
        item(json.dumps({"a.sol": {"content": "contract A {}"}, "b.sol": {"content": "contract B {}"}})),
    )
    first, second = client.lookup(1, parse_address(A)), client.lookup(1, parse_address(A))
    assert first is not None and second is not None
    assert first.sources == {"src/V.sol": "contract Vault {}"} and first.compiler_settings == {"viaIR": True}
    assert (first.contract_name, first.fully_qualified_name) == ("Vault", "src/V.sol:Vault")
    assert set(second.sources) == {"a.sol", "b.sol"}


def test_etherscan_names_above_the_project_folder_move_below_one_root() -> None:
    def reply(*paths: str, **settings: Any) -> dict[str, Any]:
        sources = {path: {"content": f"// {path}"} for path in paths}
        return item("{" + json.dumps({"sources": sources, "settings": settings}) + "}", ContractName="src/V.sol:Vault")

    client, _, _ = etherscan(
        reply("src/V.sol", "../../shared/lib/oz/A.sol", "../B.sol", remappings=["@oz/=../../shared/lib/oz/", "x"],
              libraries={"../B.sol": {"B": A}}),
        reply("/etc/passwd", "../B.sol"), reply("a/../B.sol", "B.sol", "../C.sol"), reply("../" * 9 + "B.sol"),
    )  # fmt: skip
    found = client.lookup(1, parse_address(A))
    assert found is not None
    assert set(found.sources) == {"_project/_project/src/V.sol", "shared/lib/oz/A.sol", "_project/B.sol"}
    assert [normalize_path(path) for path in found.sources] == list(found.sources)
    assert found.fully_qualified_name == "_project/_project/src/V.sol:Vault"
    assert found.compiler_settings == {
        "remappings": ["@oz/=shared/lib/oz/", "x"], "libraries": {"_project/B.sol": {"B": A}},
    }  # fmt: skip
    absolute = client.lookup(1, parse_address(A))
    assert absolute is not None and "/etc/passwd" in absolute.sources  # still refused by the path check
    with pytest.raises(SentinelError, match="two files with one name"):
        client.lookup(1, parse_address(A))
    too_deep = client.lookup(1, parse_address(A))
    assert too_deep is not None
    with pytest.raises(SentinelError, match="escapes the bundle"):
        normalize_path(next(iter(too_deep.sources)))


def event(**changes: Any) -> dict[str, Any]:
    return {
        "address": A, "topics": ["0x" + "11" * 32, "0x" + "22" * 32], "data": "0x" + "33" * 32, "blockNumber": "0x10",
        "timeStamp": "0x62c26caf", "logIndex": "0x", "transactionHash": "0x" + "44" * 32, **changes,
    }  # fmt: skip


def test_etherscan_reads_all_events_of_one_contract(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sentinel.providers.etherscan.EVENT_PAGE", 3)
    topic = b"\x11" * 32
    full, rest_of_it = [event()] * 3, [event(logIndex="0x4b")]
    client, fake, ledger = etherscan({"status": "1", "result": full}, {"status": "1", "result": rest_of_it})
    found = client.events(1, parse_address(A), topic, 20)
    assert len(found) == 4 and (found[0].log_index, found[-1].log_index) == (0, 0x4B)
    assert (found[0].block_number, found[0].timestamp, found[0].data) == (16, 0x62C26CAF, b"\x33" * 32)
    assert found[0].topics == [topic, b"\x22" * 32] and found[0].tx_hash == b"\x44" * 32
    assert "page=1&" in fake.urls[0] and "page=2&" in fake.urls[1] and "toBlock=20" in fake.urls[0]
    assert KEY not in repr(ledger.records)

    client, _, _ = etherscan({"status": "0", "message": "No records found", "result": []})
    assert client.events(1, parse_address(A), topic, 20) == []


@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        ({"status": "0", "message": "NOTOK", "result": []}, ErrorClass.INVALID_RESPONSE),
        ({"status": "0", "result": f"Invalid API Key {KEY}"}, ErrorClass.AUTH_FAILED),
        ({"status": "0", "result": "Contract source code not verified"}, ErrorClass.INVALID_RESPONSE),
        ({"status": "1", "result": [event(address=B)]}, ErrorClass.INVALID_RESPONSE),
        ({"status": "1", "result": [event(topics=["0x" + "55" * 32])]}, ErrorClass.INVALID_RESPONSE),
        ({"status": "1", "result": [event(topics=[])]}, ErrorClass.INVALID_RESPONSE),
        ({"status": "1", "result": [event(blockNumber="x")]}, ErrorClass.INVALID_RESPONSE),
        ({"status": "1", "result": ["x"]}, ErrorClass.INVALID_RESPONSE),
        (HttpReply(404, {}, b""), ErrorClass.INVALID_RESPONSE),
    ],
)
def test_etherscan_events_are_checked(reply: Any, expected: ErrorClass) -> None:
    client, _, _ = etherscan(reply)
    with pytest.raises(SentinelError) as caught:
        client.events(1, parse_address(A), b"\x11" * 32, 20)
    assert caught.value.error_class is expected and KEY not in str(caught.value)


def test_etherscan_never_returns_a_part_of_the_events(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sentinel.providers.etherscan.EVENT_PAGE", 3)
    client, fake, _ = etherscan(*[{"status": "1", "result": [event()] * 3}] * MAX_EVENT_PAGES)
    with pytest.raises(SentinelError, match="more than"):
        client.events(1, parse_address(A), b"\x11" * 32, 20)
    assert len(fake.urls) == MAX_EVENT_PAGES


def test_etherscan_names_the_logic_of_a_proxy_and_knows_vyper() -> None:
    client, _, _ = etherscan(
        item("contract P {}", Proxy="1", Implementation=B, ABI="Contract source code not verified"),
        item("# @version 0.3.10", CompilerVersion="vyper:0.3.10"),
        item("contract P {}", Proxy="1", Implementation="0x" + "0" * 40),
    )
    proxy, vyper, empty = (client.lookup(1, parse_address(A)) for _ in range(3))
    assert proxy is not None and vyper is not None and empty is not None
    assert proxy.proxy == {"isProxy": True, "proxyType": None, "implementations": [{"address": B}]}
    assert proxy.abi is None and empty.proxy is None
    assert (vyper.language, vyper.compiler_version, list(vyper.sources)) == ("Vyper", "0.3.10", ["Vault.vy"])


def test_etherscan_says_plainly_what_failed_and_never_repeats_the_key() -> None:
    assert etherscan(item(""))[0].lookup(1, parse_address(A)) is None  # nobody published source
    for message, expected in (
        (f"Invalid API Key {KEY}", ErrorClass.AUTH_FAILED),
        ("Missing or unsupported chainid parameter", ErrorClass.INVALID_INPUT),
        ("something new", ErrorClass.INVALID_RESPONSE),
    ):
        client, _, ledger = etherscan({"status": "0", "message": "NOTOK", "result": message})
        with pytest.raises(SentinelError) as caught:
            client.lookup(1, parse_address(A))
        assert caught.value.error_class is expected
        assert KEY not in caught.value.safe_message + repr(ledger.records)
    limited = {"status": "0", "message": "NOTOK", "result": "Max rate limit reached, please use API Key"}
    assert etherscan(limited, item("contract V {}"))[0].lookup(1, parse_address(A)) is not None  # tried again
    with pytest.raises(SentinelError) as caught:
        EtherscanClient(rest()[0], SecretStr("https://not-a-key"))
    assert caught.value.error_class is ErrorClass.NOT_CONFIGURED


# --- adapter files and CoinGecko --------------------------------------------------------------------------------------

REGISTRY = f"""
const x = {{ "other": {{ owner: '{C}' }} }}
module.exports = {{
  // "tiny": {{ owner: '{C}' }}
  "tiny": {{
    methodology: "holds }} and {{ and // things",
    base: {{ owner: '{A}', note: `{{`, tokens: ["{B}"] }},
  }},
  'tiny-two': {{ owner: '{C}' }},
  plain: {{ owner: '{B}' }},
}}
"""


def test_adapter_addresses_come_from_one_block_without_comments() -> None:
    client, fake, _, _ = rest(REGISTRY, f"// {C}\n/* {C} */ const u = 'https://x.test/{B}'; f('{A}', '{A}')")
    adapters = LlamaAdaptersClient(client)
    path = "registries/sumTokens.js"
    assert adapters.addresses(path, "tiny/index.js") == [parse_address(A), parse_address(B)]
    assert adapters.addresses(path, "tiny-two.js") == [parse_address(C)]
    assert adapters.addresses(path, "plain") == [parse_address(B)]
    assert adapters.addresses(path, "missing") == [] == adapters.addresses(path, None)
    assert len(fake.urls) == 1  # one file, asked for once
    assert adapters.addresses("projects/own/index.js", "own/index.js") == [parse_address(B), parse_address(A)]
    for bad in ("projects/../secrets.js", "helper/x.js", "projects/a.json", "https://evil.test/projects/a.js"):
        with pytest.raises(SentinelError):
            adapters.addresses(bad, None)
    assert len(fake.urls) == 2


def test_adapter_path_accepts_only_the_repository() -> None:
    assert adapter_path(f"{REPOSITORY}projects/a/index.js", None) == "projects/a/index.js"
    assert adapter_path(None, "a/index.js") == "projects/a/index.js"
    for bad in ("https://evil.test/projects/a.js", f"{REPOSITORY}projects/../../x.js", f"{REPOSITORY}README.md"):
        assert adapter_path(bad, "a/index.js") is None
    assert adapter_path(None, None) is None


def test_coingecko_gives_the_address_on_the_wanted_chain_only() -> None:
    client, fake, _, _ = rest({"platforms": {"base": A, "ethereum": ""}}, {"platforms": {"base": A}}, {"id": "x"})
    gecko = CoinGeckoClient(client)
    assert gecko.token_address("tiny", 8453) == A
    assert gecko.token_address("tiny", 1) is None and gecko.token_address("tiny", 8453) is None
    assert gecko.token_address("tiny", 42161) is None and len(fake.urls) == 3
    with pytest.raises(SentinelError):
        gecko.token_address("../ping", 1)


# --- selection --------------------------------------------------------------------------------------------------------


def protocol(slug: str, **changes: Any) -> LlamaProtocol:
    values: dict[str, Any] = {
        "slug": slug, "name": slug.title(), "category": "Yield", "chains": ("Ethereum",), "tvl_usd": 1000.0,
        "module": f"{slug}/index.js", **changes,
    }  # fmt: skip
    return LlamaProtocol(**values)


def test_selection_wants_one_enabled_chain_the_range_and_puts_new_unaudited_first() -> None:
    protocols = [
        protocol("audited", audits=2, listed_at=900), protocol("old", listed_at=100), protocol("new", listed_at=500),
        protocol("rich", tvl_usd=5001.0), protocol("poor", tvl_usd=299.0), protocol("unknown", tvl_usd=None),
        protocol("two", chains=("Ethereum", "Base")), protocol("elsewhere", chains=("Fantom",)),
        protocol("dead", deprecated=True), protocol("exchange", category="CEX"), protocol("seen"),
        protocol("on-base", chains=("Base",), listed_at=300),
    ]  # fmt: skip
    options: dict[str, Any] = {"min_tvl_usd": 300, "max_tvl_usd": 5000, "excluded_categories": {"CEX"},
                               "known": {"seen"}, "limit": 10}  # fmt: skip
    mapping = {"Ethereum": 1, "Base": 8453}
    found, matching = select(protocols, mapping, chain_id=None, **options)
    assert [(p.slug, c) for p, c in found] == [("new", 1), ("on-base", 8453), ("old", 1), ("audited", 1)]
    assert matching == 4
    assert [p.slug for p, _ in select(protocols, mapping, chain_id=8453, **options)[0]] == ["on-base"]
    assert select(protocols, mapping, chain_id=None, **{**options, "limit": 1})[1] == 4


def test_addresses_of_a_project_leave_out_common_coins_and_keep_the_token_apart() -> None:
    adapters = LlamaAdaptersClient(rest(f"['{A}', '{WETH}', '{B}']")[0])
    found, problems, again = find_addresses(protocol("tiny", token=B), 1, adapters, None)
    assert [(to_checksum(a.address).lower(), a.role) for a in found] == [(A, "holds_funds"), (B, "token")]
    assert problems == [] and not again
    # DefiLlama names the token on another chain: that address is not taken, CoinGecko is asked
    gecko = CoinGeckoClient(rest({"platforms": {"base": C}})[0])
    found, _, _ = find_addresses(protocol("tiny", token=B, gecko_id="tiny"), 8453, None, gecko)
    assert [(a.address, a.source) for a in found] == [(parse_address(C), "coingecko")]


def test_a_project_without_address_is_looked_at_again_only_after_a_passing_failure() -> None:
    busy = LlamaAdaptersClient(rest(*[HttpReply(503, {}, b"")] * 3)[0])
    found, problems, again = find_addresses(protocol("tiny"), 1, busy, None)
    assert found == [] and again and "server error" in problems[0]
    gone = LlamaAdaptersClient(rest(HttpReply(404, {}, b""))[0])
    found, problems, again = find_addresses(protocol("tiny"), 1, gone, None)
    assert (found, problems, again) == ([], ["no source names a contract of this project"], False)
    many = LlamaAdaptersClient(rest(" ".join(f"0x{n:040x}" for n in range(1, 12)))[0])
    found, problems, _ = find_addresses(protocol("tiny"), 1, many, None)
    assert len(found) == 8 and "names 11 contracts" in problems[0]
