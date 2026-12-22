"""DefiLlama adapter unit tests (no network, no database; synthetic data, see tests/llama_fixture.py)."""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evidence import EVIDENCE_CLASSES, METHOD_EVIDENCE_CLASS, evidence_class_for
from sentinel.db.models import OBSERVATION_METHODS, Chain
from sentinel.discovery.listing import chain_mapping, rank_chains, select_protocols
from sentinel.providers.defillama import DefiLlamaClient, check_slug
from sentinel.providers.jsonrpc import HttpReply

from .llama_fixture import FakeLlama, ok


class Ledger:
    def __init__(self) -> None:
        self.before = 0
        self.records: list[dict[str, Any]] = []

    def before_call(self, provider_id: str) -> None:
        self.before += 1

    def record(self, provider_id: str, **kw: Any) -> uuid.UUID | None:
        self.records.append(kw)
        return None


def make(
    transport: FakeLlama, *, base_url: str = "https://api.llama.fi", **kw: Any
) -> tuple[DefiLlamaClient, Ledger, list[float]]:
    ledger, sleeps = Ledger(), list[float]()
    max_bytes = kw.pop("max_bytes", 1_000_000)
    client = DefiLlamaClient(
        provider_id="defillama", base_url=base_url, accounting=ledger, timeout_s=5, max_response_bytes=max_bytes,
        rate_limit_per_sec=1000, user_agent="test-agent", transport=transport, sleep=sleeps.append, **kw,
    )  # fmt: skip
    return client, ledger, sleeps


def test_only_the_official_free_host_is_accepted() -> None:
    for bad in (
        "https://pro-api.llama.fi",
        "https://defillama.com",
        "http://api.llama.fi",
        "https://api.llama.fi.evil",
    ):
        with pytest.raises(SentinelError) as exc:
            make(FakeLlama(), base_url=bad)
        assert exc.value.error_class is ErrorClass.POLICY_BLOCKED


def test_path_allowlist_is_enforced_before_any_io() -> None:
    fake = FakeLlama()
    client, ledger, _ = make(fake)
    for path in (
        "/api/protocols",
        "/protocol/../v2/chains",
        "/protocol/Bad Slug",
        "/pools",
        "/protocols?x=1",
        "/usage/k",
    ):
        with pytest.raises(SentinelError) as exc:
            client._get(path)
        assert exc.value.error_class is ErrorClass.POLICY_BLOCKED
    assert fake.urls == [] and ledger.before == 0 and ledger.records == []
    with pytest.raises(SentinelError):
        check_slug("UPPER")


def test_parsing_is_defensive_and_requests_carry_no_credentials() -> None:
    fake = FakeLlama(tag="u")
    client, ledger, _ = make(fake)
    chains = client.chains()
    assert [(c.name, c.chain_id) for c in chains] == [
        ("Ethereum", 1),
        ("Arbitrum", 42161),
        ("Optimism", 10),
        ("NotEvm", None),
    ]
    listed = client.protocols()
    assert "Bad Slug!" not in {p.slug for p in listed} and len(listed) == 6
    detail = client.protocol("syn-lend-u")
    assert detail.website_url == "https://synthetic.example.invalid" and detail.current_chain_tvls["Ethereum"] == 400.0
    assert all(u.startswith("https://api.llama.fi/") and "?" not in u and "key" not in u for u in fake.urls)
    assert ledger.before == 3 and [r["method"] for r in ledger.records] == [
        "GET /v2/chains",
        "GET /protocols",
        "GET /protocol/syn-lend-u",
    ]
    assert all(r["error_class"] is None for r in ledger.records)


def test_rate_limit_retry_honours_retry_after_and_is_bounded() -> None:
    fake = FakeLlama(script={"/v2/chains": [HttpReply(429, {"retry-after": "3"}, b""), ok([])]})
    client, ledger, sleeps = make(fake)
    assert client.chains() == []
    assert 3.0 in sleeps and len(fake.urls) == 2
    assert [r["error_class"] for r in ledger.records] == [ErrorClass.RATE_LIMITED, None]

    fake = FakeLlama(script={"/protocols": [HttpReply(503, {}, b"")] * 5})
    client, ledger, sleeps = make(fake, max_retries=2)
    with pytest.raises(SentinelError) as exc:
        client.protocols()
    assert exc.value.error_class is ErrorClass.TRANSIENT and len(fake.urls) == 3

    fake = FakeLlama(script={"/protocols": [HttpReply(429, {"retry-after": "3600"}, b"")]})
    client, _, sleeps = make(fake)
    with pytest.raises(SentinelError) as exc:
        client.protocols()
    assert exc.value.error_class is ErrorClass.RATE_LIMITED and len(fake.urls) == 1 and 3600.0 not in sleeps


@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        (HttpReply(402, {}, b"{}"), ErrorClass.POLICY_BLOCKED),  # paid-plan endpoint: never worked around
        (HttpReply(404, {}, b""), ErrorClass.NOT_FOUND),
        (HttpReply(403, {}, b""), ErrorClass.AUTH_FAILED),
        (HttpReply(200, {}, b"<html>"), ErrorClass.INVALID_RESPONSE),
        (HttpReply(200, {}, b"[" + b"1," * 600 + b"1]"), ErrorClass.INVALID_RESPONSE),  # larger than max_bytes
        (HttpReply(200, {}, json.dumps({"not": "a list"}).encode()), ErrorClass.INVALID_RESPONSE),
    ],
)
def test_error_classes_without_retry(reply: HttpReply, expected: ErrorClass) -> None:
    fake = FakeLlama(script={"/v2/chains": [reply]})
    client, _, _ = make(fake, max_bytes=1000)
    with pytest.raises(SentinelError) as exc:
        client.chains()
    assert exc.value.error_class is expected and len(fake.urls) == 1


def test_per_run_call_budget() -> None:
    client, _, _ = make(FakeLlama(), max_calls=1)
    client.chains()
    with pytest.raises(SentinelError) as exc:
        client.protocols()
    assert exc.value.error_class is ErrorClass.BUDGET_EXHAUSTED


def test_selection_maps_only_enabled_registry_chains_and_keeps_tvl_transient() -> None:
    client, _, _ = make(FakeLlama(tag="s"))
    registry = [Chain(id=1, enabled=True), Chain(id=42161, enabled=True), Chain(id=10, enabled=False)]
    llama_chains = client.chains()
    mapping = chain_mapping(llama_chains, registry)
    assert mapping == {"Ethereum": 1, "Arbitrum": 42161}
    ranked = rank_chains(llama_chains, registry)
    assert [r.llama_name for r in ranked][:2] == ["Ethereum", "Arbitrum"] and not ranked[2].enabled
    selected, on_enabled, eligible = select_protocols(
        client.protocols(), mapping, min_tvl_usd=1_000_000, excluded_categories={"CEX"}, max_protocols=1
    )
    assert on_enabled == 4  # lend, dex, small, cex (other: non-EVM chain, op: chain disabled)
    assert eligible == 2 and [(p.slug, ids) for p, ids in selected] == [("syn-lend-s", [1, 42161])]


def test_every_observation_method_has_exactly_one_evidence_class() -> None:
    assert set(METHOD_EVIDENCE_CLASS) == set(OBSERVATION_METHODS)
    assert set(METHOD_EVIDENCE_CLASS.values()) <= set(EVIDENCE_CLASSES)
    assert evidence_class_for("provider_listing") == "third_party_metadata"
    assert evidence_class_for("event_index") == "onchain_observation"
    with pytest.raises(ValueError, match="no evidence class"):
        evidence_class_for("made_up")
