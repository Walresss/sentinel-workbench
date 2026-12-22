"""Typed request/response schemas for the contract intelligence endpoints."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_serializer, model_validator

from sentinel.api.discovery_schemas import CandidateOut
from sentinel.core.evidence import ANALYSIS_ORIGIN
from sentinel.core.evm import to_checksum


class _Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


def _hex(value: bytes | None) -> str | None:
    return "0x" + value.hex() if value is not None else None


class ContractIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    chain_id: int = Field(gt=0)
    address: str = Field(min_length=42, max_length=42)
    note: str = Field(default="", max_length=500, pattern=r"^[^\x00]*$")


class SourceFileIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(min_length=1, max_length=300)
    content: str = Field(max_length=1024 * 1024)


class SourceUploadIn(BaseModel):
    """Operator/customer source as text: a compiler standard-JSON input, or a list of files. No archives, no URLs."""

    model_config = ConfigDict(extra="forbid")
    standard_json: dict[str, Any] | None = None
    files: list[SourceFileIn] | None = Field(default=None, max_length=1000)
    language: str | None = Field(default=None, max_length=20)
    compiler_version: str | None = Field(default=None, max_length=80)
    compiler_settings: dict[str, Any] | None = None
    contract_name: str | None = Field(default=None, max_length=430)
    abi: list[Any] | None = Field(default=None, max_length=2000)
    attestation: str = Field(min_length=10, max_length=1000, pattern=r"^[^\x00]*$")

    @model_validator(mode="after")
    def _exactly_one_source(self) -> SourceUploadIn:
        if (self.standard_json is None) == (self.files is None):
            raise ValueError("provide exactly one of standard_json or files")
        if self.standard_json is not None and (self.language or self.compiler_settings):
            raise ValueError("language and compiler_settings come from standard_json")
        return self


class ProtocolLinkIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    contract_id: uuid.UUID
    role: str | None = Field(default=None, pattern=r"^[a-z0-9_]{2,60}$")
    evidence_url: str = Field(pattern=r"^https://[^\s]{3,500}$")
    note: str = Field(default="", max_length=500, pattern=r"^[^\x00]*$")


class ContractOut(_Out):
    id: uuid.UUID
    chain_id: int
    address: bytes
    kind: str
    code_hash: bytes | None
    code_checked_block: int | None
    metadata_hash: bytes | None
    compiler_hint: str | None
    verification_status: str
    verification_origin: str | None
    latest_snapshot_id: uuid.UUID | None
    proxy_status: str
    confidence: str
    confidence_score: int
    analysis_readiness: str
    readiness_reason: str
    assessment_origin: str = ANALYSIS_ORIGIN  # confidence and readiness are Sentinel-generated analysis
    next_change_check_at: datetime | None
    first_seen_at: datetime
    updated_at: datetime

    @field_serializer("address")
    def _address(self, value: bytes) -> str:
        return to_checksum(value)

    @field_serializer("code_hash", "metadata_hash")
    def _hash(self, value: bytes | None) -> str | None:
        return _hex(value)


class SnapshotOut(_Out):
    id: uuid.UUID
    contract_id: uuid.UUID
    match_type: str
    verification_origin: str
    language: str
    compiler_version: str | None
    contract_name: str | None
    fully_qualified_name: str | None
    abi_entry_count: int | None
    bundle_sha256: bytes
    file_count: int
    total_bytes: int
    declared_licenses: list[str]
    supersedes_snapshot_id: uuid.UUID | None
    source_component_id: str
    provider_id: str | None
    usage_mode: str
    retrieval_url: str | None
    uploaded_by: uuid.UUID | None
    created_at: datetime

    @field_serializer("bundle_sha256")
    def _sha(self, value: bytes) -> str:
        return value.hex()


class SourceFileOut(_Out):
    id: uuid.UUID
    path: str
    sha256: bytes
    size_bytes: int
    spdx_license_id: str | None

    @field_serializer("sha256")
    def _sha(self, value: bytes) -> str:
        return value.hex()


class SnapshotDetailOut(BaseModel):
    snapshot: SnapshotOut
    compiler_settings: dict[str, Any]
    dependency_graph: dict[str, Any]
    files: list[SourceFileOut]
    diff: dict[str, Any] | None


class SourceUploadOut(BaseModel):
    created: bool  # False: an identical bundle is already stored for this contract
    is_latest: bool  # False: a provider-verified snapshot stays the latest one
    snapshot: SnapshotOut
    contract: ContractOut


class AbiOut(BaseModel):
    summary: dict[str, Any]
    abi: list[dict[str, Any]]


class EvidenceOut(_Out):
    id: uuid.UUID
    method: str
    evidence_class: str
    block_number: int | None
    block_hash: bytes | None
    raw_value: bytes | None
    decoded_address: bytes | None
    detail: dict[str, Any]
    source_component_id: str
    provider_id: str | None
    usage_mode: str
    job_id: uuid.UUID | None
    created_at: datetime

    @field_serializer("block_hash", "raw_value")
    def _bytes(self, value: bytes | None) -> str | None:
        return _hex(value)

    @field_serializer("decoded_address")
    def _address(self, value: bytes | None) -> str | None:
        return to_checksum(value) if value is not None else None


class RelationOut(BaseModel):
    id: uuid.UUID
    relation: str
    status: str
    confidence: str
    from_contract_id: uuid.UUID
    from_address: str
    to_contract_id: uuid.UUID
    to_address: str
    evidence_ids: list[uuid.UUID]
    valid_from_block: int | None
    valid_to_block: int | None
    observed_at: datetime
    ended_at: datetime | None


class AcquisitionOut(_Out):
    id: uuid.UUID
    outcome: str
    snapshot_id: uuid.UUID | None
    attempts: list[dict[str, Any]]
    blocked_providers: list[dict[str, Any]]
    requested_by: uuid.UUID | None
    job_id: uuid.UUID | None
    started_at: datetime
    finished_at: datetime


class ContractDetailOut(BaseModel):
    contract: ContractOut
    associations: list[CandidateOut]
    latest_snapshot: SnapshotOut | None
    relations: list[RelationOut]
    evidence: list[EvidenceOut]
    analysis_runtime_note: str = (
        "readiness covers source availability only; security analyzers need the isolated execution tier (ADR-034)"
    )


def relation_out(relation: Any, source: Any, target: Any) -> RelationOut:
    return RelationOut(
        id=relation.id,
        relation=relation.relation,
        status=relation.status,
        confidence=relation.confidence,
        from_contract_id=source.id,
        from_address=to_checksum(source.address),
        to_contract_id=target.id,
        to_address=to_checksum(target.address),
        evidence_ids=relation.evidence_ids,
        valid_from_block=relation.valid_from_block,
        valid_to_block=relation.valid_to_block,
        observed_at=relation.observed_at,
        ended_at=relation.ended_at,
    )
