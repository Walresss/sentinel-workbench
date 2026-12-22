"""Search for small, young projects and the contracts that hold their money (ADR-047).

DefiLlama says which projects exist, on which chain and roughly how much they hold. This module keeps those on exactly
one enabled chain with a TVL inside a given range, unaudited and recently listed ones first, and then looks for contract
addresses: first in DefiLlama's TVL adapter (the contracts that hold the money), then the token that DefiLlama names,
and only without such a token at CoinGecko.

Every address is a claim by a third party (evidence class ``third_party_metadata``, low confidence). It allows reading
the published source and nothing else: no test, no transaction and no statement about scope follows from it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import parse_address, to_checksum
from sentinel.discovery.listing import SOURCE
from sentinel.discovery.service import Discovery, DiscoveryService, Provenance
from sentinel.providers import coingecko
from sentinel.providers.coingecko import CoinGeckoClient
from sentinel.providers.defillama import ATTRIBUTION, LlamaProtocol
from sentinel.providers.llama_adapters import REPOSITORY, LlamaAdaptersClient, adapter_path

SCAN = "small_project"
PASSING = (ErrorClass.TRANSIENT, ErrorClass.RATE_LIMITED, ErrorClass.BUDGET_EXHAUSTED)
HOLDS_FUNDS, TOKEN, IMPLEMENTATION = "holds_funds", "token", "implementation"
ALL_ATTRIBUTION = f"{ATTRIBUTION} Token addresses also: {coingecko.ATTRIBUTION} Source: Powered by Etherscan.io APIs."
MAX_CONTRACTS = 8  # of one project; an adapter that names more is mostly a list of pools
CHAIN_PREFIX = {1: "ethereum", 8453: "base"}  # in the token address that DefiLlama states
# Adapters also name the coins that a project holds. These belong to somebody else.
COMMON_TOKENS: dict[int, frozenset[bytes]] = {
    1: frozenset(
        parse_address(a)
        for a in (
            "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",  # WETH
            "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",  # USDC
            "0xdAC17F958D2ee523a2206206994597C13D831ec7",  # USDT
            "0x6B175474E89094C44Da98b954EedeAC495271d0F",  # DAI
            "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599",  # WBTC
            "0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84",  # stETH
            "0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0",  # wstETH
        )
    ),
    8453: frozenset(
        parse_address(a)
        for a in (
            "0x4200000000000000000000000000000000000006",  # WETH
            "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",  # USDC
            "0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA",  # USDbC
            "0x50c5725949A6F0c72E6C4a641F24049A917DB0Cb",  # DAI
            "0x2Ae3F1Ec7F1F5012CFEab0185bfc7aa3cf0DEc22",  # cbETH
            "0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf",  # cbBTC
        )
    ),
}


@dataclass(frozen=True)
class ProjectAddress:
    address: bytes
    role: str
    source: str  # provider that named it
    evidence: dict[str, Any]


@dataclass
class ProjectReport:
    slug: str
    name: str
    chain_id: int
    audits: int
    contracts: list[dict[str, str]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def select(
    protocols: list[LlamaProtocol],
    mapping: dict[str, int],
    *,
    chain_id: int | None,
    min_tvl_usd: float,
    max_tvl_usd: float,
    excluded_categories: set[str],
    known: set[str],
    limit: int,
) -> tuple[list[tuple[LlamaProtocol, int]], int]:
    """(projects to look at now, how many match). One chain only: an adapter does not say where an address lives."""
    found = [
        (p, mapping[p.chains[0]])
        for p in protocols
        if len(p.chains) == 1
        and p.chains[0] in mapping
        and chain_id in (None, mapping[p.chains[0]])
        and p.tvl_usd is not None
        and min_tvl_usd <= p.tvl_usd <= max_tvl_usd
        and not p.deprecated
        and (p.category or "") not in excluded_categories
        and p.slug not in known
    ]
    found.sort(key=lambda item: (item[0].audits > 0, -(item[0].listed_at or 0), item[0].slug))
    return found[:limit], len(found)


def _token(p: LlamaProtocol, chain_id: int) -> bytes | None:
    prefix, _, raw = (p.token or "").rpartition(":")
    if (prefix or "ethereum").lower() != CHAIN_PREFIX.get(chain_id):
        return None
    try:
        return parse_address(raw.lower())
    except SentinelError:
        return None


def find_addresses(
    p: LlamaProtocol, chain_id: int, adapters: LlamaAdaptersClient | None, gecko: CoinGeckoClient | None
) -> tuple[list[ProjectAddress], list[str], bool]:
    """Addresses of one project, what went wrong on the way, and whether to look again later.

    One source that fails does not stop the others. A failure that passes (a busy server) must not mark a project as
    looked at when it left the project without any address.
    """
    problems: list[str] = []
    passing = False
    token = _token(p, chain_id)
    from_llama = token is not None
    path = adapter_path(p.code_path, p.module)
    named: list[bytes] = []
    if adapters is not None and path is not None:
        try:
            named = adapters.addresses(path, p.module)
        except SentinelError as exc:
            problems.append(f"TVL adapter: {exc.safe_message}")
            passing |= exc.error_class in PASSING
    if token is None and gecko is not None and p.gecko_id:
        try:
            raw = gecko.token_address(p.gecko_id, chain_id)
            token = parse_address(raw.lower()) if raw else None
        except SentinelError as exc:
            problems.append(f"CoinGecko: {exc.safe_message}")
            passing |= exc.error_class in PASSING
    common = COMMON_TOKENS.get(chain_id, frozenset())
    held = [a for a in named if a != token and a not in common]
    if len(held) > MAX_CONTRACTS:
        problems.append(f"the TVL adapter names {len(held)} contracts; only the first {MAX_CONTRACTS} are kept")
    out = [
        ProjectAddress(a, HOLDS_FUNDS, "defillama_adapters", {"url": f"{REPOSITORY}{path}", "attribution": ATTRIBUTION})
        for a in held[:MAX_CONTRACTS]
    ]
    if token is not None and token not in common:
        listing = {"url": f"https://defillama.com/protocol/{p.slug}", "attribution": ATTRIBUTION}
        coin = {"url": f"https://www.coingecko.com/en/coins/{p.gecko_id}", "attribution": coingecko.ATTRIBUTION}
        out.append(ProjectAddress(token, TOKEN, SOURCE if from_llama else "coingecko", listing if from_llama else coin))
    if not out and not problems:
        problems.append("no source names a contract of this project")
    return out, problems, passing and not out


def record(
    service: DiscoveryService,
    p: LlamaProtocol,
    chain_id: int,
    addresses: list[ProjectAddress],
    provenance: dict[str, Provenance],
    *,
    tvl_range: tuple[float, float],
) -> list[tuple[str, ProjectAddress]]:
    """Store the project, what is known about it and its addresses; returns (association id, address)."""
    listed = datetime.fromtimestamp(p.listed_at, UTC).date().isoformat() if p.listed_at else None
    service.record_protocol_fact(
        p.slug, p.name, {"category": p.category, "website_url": p.website_url},
        method="provider_listing", evidence_type="provider_listing",
        claim={
            "scan": SCAN, "name": p.name, "category": p.category, "chain_id": chain_id, "listed_on": listed,
            "audits": p.audits, "website": p.website_url, "github": list(p.github),
        },
        evidence={
            "url": f"https://defillama.com/protocol/{p.slug}", "attribution": ATTRIBUTION,
            "verification": "unverified third-party metadata",
            "selection": f"TVL between {tvl_range[0]:.0f} and {tvl_range[1]:.0f} USD when it was read "
            "(the value itself is not kept)",
        },
        identity={"source": SOURCE, "scan": SCAN, "slug": p.slug}, prov=provenance[SOURCE],
    )  # fmt: skip
    stored: list[tuple[str, ProjectAddress]] = []
    for item in addresses:
        result = service.record_candidate(
            Discovery(
                protocol_slug=p.slug, protocol_name=p.name, chain_id=chain_id, address=item.address, role=item.role,
                method="provider_listing", evidence_type="provider_listing",
                claim={"address": to_checksum(item.address), "role": item.role, "source": item.source},
                evidence={**item.evidence, "verification": "unverified third-party metadata"},
                identity={"source": item.source, "scan": SCAN},
            ),
            provenance[item.source],
        )  # fmt: skip
        stored.append((str(result.association_id), item))
    return stored
