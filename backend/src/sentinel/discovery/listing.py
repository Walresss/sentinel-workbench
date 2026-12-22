"""Listing-based discovery from DefiLlama (method D6; ADR-036).

Flow: ``/v2/chains`` (chain TVL, transient) -> map DefiLlama chains to Sentinel's EIP-155 registry by the chainId
DefiLlama states -> ``/protocols`` -> keep protocols listed on at least one *enabled* registry chain, above a TVL
threshold and outside excluded categories -> rank by TVL (transient) -> record the top N as protocol candidates
(``record_listing``). TVL values select and order candidates in memory only; they are never stored.

Everything recorded is ``third_party_metadata``: a DefiLlama listing says a protocol exists and where DefiLlama
tracks it, not which contracts belong to it. It never creates contract associations, never makes anything
research-eligible on its own, and scores below MEDIUM unless corroborated (confidence_rules.yaml).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from sentinel.compliance.policy import PolicyEngine
from sentinel.db.models import Chain
from sentinel.discovery.service import DiscoveryService, Provenance
from sentinel.providers.defillama import (
    ATTRIBUTION,
    BASE_URL,
    COMPONENT_ID,
    TERMS_URL,
    TERMS_VERSION,
    DefiLlamaClient,
    LlamaChain,
    LlamaProtocol,
)

SOURCE = "defillama"
RETAINED_FIELDS = ("protocol slug", "protocol name", "category", "listed EIP-155 chain ids")
NOT_RETAINED = ("TVL and TVL changes", "historical series", "raw API responses", "descriptions/logos/social links")


@dataclass(frozen=True)
class ChainTvl:
    """Transient chain TVL row (not persisted)."""

    llama_name: str
    chain_id: int | None
    tvl_usd: float | None
    in_registry: bool
    enabled: bool


@dataclass
class ListingReport:
    provider_id: str
    fetched_at: datetime
    attribution: str = ATTRIBUTION
    chains: list[ChainTvl] = field(default_factory=list)  # transient, ranked by TVL
    protocols_listed: int = 0
    protocols_on_enabled_chains: int = 0
    protocols_eligible: int = 0
    recorded: list[dict[str, Any]] = field(default_factory=list)  # slug/name/chain ids (no TVL)
    new_observations: int = 0
    duplicates: int = 0
    retained_fields: tuple[str, ...] = RETAINED_FIELDS
    not_retained: tuple[str, ...] = NOT_RETAINED


def rank_chains(llama_chains: list[LlamaChain], registry: list[Chain]) -> list[ChainTvl]:
    by_id = {c.id: c for c in registry}
    rows = [
        ChainTvl(
            llama_name=lc.name,
            chain_id=lc.chain_id,
            tvl_usd=lc.tvl_usd,
            in_registry=lc.chain_id in by_id,
            enabled=lc.chain_id in by_id and by_id[lc.chain_id].enabled,
        )
        for lc in llama_chains
    ]
    return sorted(rows, key=lambda r: -(r.tvl_usd or 0.0))


def chain_mapping(llama_chains: list[LlamaChain], registry: list[Chain]) -> dict[str, int]:
    """DefiLlama chain name -> EIP-155 id, only for enabled chains in Sentinel's registry (by stated chainId)."""
    enabled = {c.id for c in registry if c.enabled}
    return {lc.name: lc.chain_id for lc in llama_chains if lc.chain_id is not None and lc.chain_id in enabled}


def select_protocols(
    protocols: list[LlamaProtocol],
    mapping: dict[str, int],
    *,
    min_tvl_usd: float,
    excluded_categories: set[str],
    max_protocols: int,
) -> tuple[list[tuple[LlamaProtocol, list[int]]], int, int]:
    on_enabled = [(p, sorted({mapping[c] for c in p.chains if c in mapping})) for p in protocols]
    on_enabled = [(p, ids) for p, ids in on_enabled if ids]
    eligible = [
        (p, ids)
        for p, ids in on_enabled
        if p.tvl_usd is not None and p.tvl_usd >= min_tvl_usd and (p.category or "") not in excluded_categories
    ]
    eligible.sort(key=lambda item: (-(item[0].tvl_usd or 0.0), item[0].slug))
    return eligible[:max_protocols], len(on_enabled), len(eligible)


def run_listing_discovery(
    session: Session,
    service: DiscoveryService,
    client: DefiLlamaClient,
    registry: list[Chain],
    *,
    prov: Provenance,
    min_tvl_usd: float,
    max_protocols: int,
    excluded_categories: set[str],
) -> ListingReport:
    report = ListingReport(provider_id=client.provider_id, fetched_at=datetime.now(UTC))
    llama_chains = client.chains()
    report.chains = rank_chains(llama_chains, registry)
    mapping = chain_mapping(llama_chains, registry)
    protocols = client.protocols()
    report.protocols_listed = len(protocols)
    selected, report.protocols_on_enabled_chains, report.protocols_eligible = select_protocols(
        protocols, mapping, min_tvl_usd=min_tvl_usd, excluded_categories=excluded_categories,
        max_protocols=max_protocols,
    )  # fmt: skip
    if not selected:
        return report
    PolicyEngine(session).require(COMPONENT_ID, prov.usage_mode, "store")  # minimal identifiers only (ADR-036)
    for protocol, chain_ids in selected:
        evidence = {
            "provider": SOURCE,
            "endpoint": f"GET {BASE_URL}/protocols",
            "source_url": f"https://defillama.com/protocol/{protocol.slug}",
            "terms_url": TERMS_URL,
            "terms_version": TERMS_VERSION,
            "attribution": ATTRIBUTION,
            "verification": "unverified third-party metadata",
            "selection": f"listed on an enabled registry chain; TVL >= {min_tvl_usd:.0f} USD at fetch time "
            "(the TVL value itself is not retained)",
        }
        recorded, new, dup = service.record_listing(
            slug=protocol.slug, name=protocol.name, category=protocol.category, chain_ids=chain_ids,
            evidence=evidence, source=SOURCE, prov=prov,
        )  # fmt: skip
        report.new_observations += new
        report.duplicates += dup
        report.recorded.append({"slug": protocol.slug, "protocol_id": str(recorded.id), "chain_ids": chain_ids})
    return report
