"""Typed request/response schemas for the discovery endpoints (chains, providers, campaigns, discovery)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_serializer

from sentinel.core.evidence import ANALYSIS_ORIGIN
from sentinel.core.evm import to_checksum


class _Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class ChainOut(_Out):
    id: int
    name: str
    short_name: str | None
    chain_label: str | None
    native_currency_name: str | None
    native_currency_symbol: str | None
    native_currency_decimals: int | None
    is_testnet: bool
    enabled: bool
    capabilities: list[str]
    extras: dict[str, Any]
    source_component_id: str | None
    source_revision: str | None
    metadata_synced_at: datetime | None
    last_discovery_at: datetime | None


class ProviderStateOut(BaseModel):
    provider_id: str
    capability: str
    chain_id: int | None
    component_id: str
    adapter: str
    status: str
    reason: str
    how_to_enable: str | None
    priority: int
    last_health_at: datetime | None
    last_health_status: str | None


class CursorOut(_Out):
    chain_id: int
    provider_id: str
    watch_key: str
    last_block: int
    mode: str
    status: str
    status_reason: str | None
    last_run_at: datetime | None


class ChainDetailOut(BaseModel):
    chain: ChainOut
    data_availability: str
    onchain_access: str
    discovery_status: str
    last_indexed_at: datetime | None
    providers: list[ProviderStateOut]
    cursors: list[CursorOut]


class ChainPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool
    reason: str = Field(min_length=3, max_length=500)


class ChainImportOut(BaseModel):
    revision: str
    inserted: list[int]
    refreshed: list[int]
    enabled_on_insert: list[int]


class SecretIn(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    value: SecretStr = Field(min_length=1, max_length=2048)


class ProviderSettingOut(BaseModel):
    provider_id: str
    adapter: str
    capabilities: list[str]
    chain_id: int | None
    component_id: str
    enabled: bool
    priority: int
    rate_limit_per_sec: float | None
    daily_quota: int | None
    timeout_ms: int | None
    public_endpoint: str | None
    secret_name: str | None
    secret_source: str | None
    secret_protection: str | None
    can_save_secret: bool
    secret_note: str
    status: str
    reason: str
    how_to_enable: str | None
    last_health_at: datetime | None
    last_health_status: str | None


class ProviderSyncOut(BaseModel):
    revision: str
    upserted: int
    disabled_ids: list[str]


class CampaignOut(_Out):
    id: uuid.UUID
    name: str
    description: str
    status: str
    usage_mode: str
    chains: list[int]
    discovery_methods: list[str]
    provider_allowlist: list[str]
    sources: dict[str, Any]
    block_ranges: dict[str, Any]
    budgets: dict[str, Any]
    cadence_minutes: int
    policy_revision: int
    approval_id: uuid.UUID | None
    expires_at: datetime | None
    next_run_at: datetime | None
    last_run_at: datetime | None
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class CampaignDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["approved", "rejected"]
    valid_until: datetime | None = None
    reason: str = Field(min_length=3, max_length=1000)


class ReasonBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=3, max_length=500)


class ProtocolOut(_Out):
    id: uuid.UUID
    canonical_slug: str
    name: str
    category: str | None
    website_url: str | None
    docs_url: str | None
    status: str
    confidence: str
    confidence_score: int
    confidence_origin: str = ANALYSIS_ORIGIN  # confidence/status are Sentinel-generated analysis (ADR-036)
    seed_tier: int | None
    first_seen_at: datetime
    last_seen_at: datetime


class ObservationOut(_Out):
    id: uuid.UUID
    method: str
    subject_type: str
    protocol_id: uuid.UUID | None
    contract_id: uuid.UUID | None
    chain_id: int | None
    claim: dict[str, Any]
    evidence: dict[str, Any]
    evidence_type: str | None
    evidence_class: str  # third_party_metadata | onchain_observation | curated_reference | ... (core/evidence.py)
    watch_key: str | None
    block_number: int | None
    block_hash: bytes | None
    tx_hash: bytes | None
    log_index: int | None
    observed_at: datetime
    source_component_id: str
    provider_id: str | None
    usage_mode: str
    raw_response_id: uuid.UUID | None
    campaign_id: uuid.UUID | None
    job_id: uuid.UUID | None
    retracted: bool = False

    @field_serializer("block_hash", "tx_hash")
    def _hex(self, value: bytes | None) -> str | None:
        return "0x" + value.hex() if value is not None else None


class ProtocolDetailOut(BaseModel):
    protocol: ProtocolOut
    confidence_basis: dict[str, Any]
    chain_ids: list[int]
    evidence: list[ObservationOut]


class CandidateOut(BaseModel):
    id: uuid.UUID
    protocol_id: uuid.UUID
    protocol_slug: str
    protocol_name: str
    contract_id: uuid.UUID
    chain_id: int
    address: str
    contract_kind: str
    code_hash: str | None
    role: str | None
    discovery_method: str | None
    evidence_type: str
    confidence: str
    confidence_score: int
    confidence_basis: dict[str, Any]
    review_status: str
    research_eligibility: str
    eligibility_reason: str | None
    assessment_origin: str = ANALYSIS_ORIGIN  # confidence, review and eligibility are Sentinel-generated analysis
    first_discovered_at: datetime
    last_verified_at: datetime | None


class CandidateDetailOut(BaseModel):
    candidate: CandidateOut
    provenance: list[ObservationOut]


class CandidateReview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["confirmed", "rejected"]
    reason: str = Field(min_length=3, max_length=1000)


class TargetIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    chain_id: int = Field(gt=0)
    address: str = Field(min_length=42, max_length=42)
    protocol_slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    protocol_name: str = Field(min_length=1, max_length=120)
    role: str | None = Field(default=None, pattern=r"^[a-z0-9_]{2,60}$")
    evidence_url: str = Field(pattern=r"^https://[^\s]{3,500}$")
    note: str = Field(default="", max_length=500)


class ProtocolIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    name: str = Field(min_length=1, max_length=120)
    category: str | None = Field(default=None, max_length=60)
    website_url: str | None = Field(default=None, pattern=r"^https://[^\s]{3,300}$")
    docs_url: str | None = Field(default=None, pattern=r"^https://[^\s]{3,300}$")
    evidence_url: str = Field(pattern=r"^https://[^\s]{3,500}$")


class DiscoverySummaryOut(BaseModel):
    counts: dict[str, int]
    chains: list[dict[str, Any]]
    live_onchain_discovery: bool
    note: str


def candidate_out(row: Any, *, method: str | None = None) -> CandidateOut:
    a, c, p = row.association, row.contract, row.protocol
    return CandidateOut(
        id=a.id,
        protocol_id=p.id,
        protocol_slug=p.canonical_slug,
        protocol_name=p.name,
        contract_id=c.id,
        chain_id=c.chain_id,
        address=to_checksum(c.address),
        contract_kind=c.kind,
        code_hash="0x" + c.code_hash.hex() if c.code_hash else None,
        role=a.role,
        discovery_method=method,
        evidence_type=a.evidence_type,
        confidence=a.confidence,
        confidence_score=a.confidence_score,
        confidence_basis=a.confidence_basis or {},
        review_status=a.review_status,
        research_eligibility=a.research_eligibility,
        eligibility_reason=a.eligibility_reason,
        first_discovered_at=a.first_seen_at,
        last_verified_at=a.last_verified_at,
    )


class SmallProjectContractOut(BaseModel):
    contract_id: uuid.UUID
    address: str
    role: str | None
    verification_status: str
    analysis_readiness: str
    contract_name: str | None
    snapshot_id: uuid.UUID | None
    findings: int  # unconfirmed warnings included


class SmallProjectOut(BaseModel):
    """One project as DefiLlama describes it (unverified). No TVL: Sentinel does not keep it."""

    protocol_id: uuid.UUID
    name: str
    category: str | None
    chain_id: int
    listed_on: str | None
    audits: int
    website: str | None
    github: list[str]
    found_at: datetime
    contracts: list[SmallProjectContractOut]


class SourceChannelOut(BaseModel):
    chain_id: int
    chain_name: str
    ready: bool
    reasons: list[str]  # why each provider that could deliver source is not used


class SmallProjectsOut(BaseModel):
    projects: list[SmallProjectOut]
    source: list[SourceChannelOut]
    attribution: str
