"""ORM models: core, discovery, contract, analysis, finding, validation and report tables.

The schema itself is created by Alembic (migrations/versions/0001_core.py); a test checks that these models
and the migrated schema do not drift apart.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    Numeric,
    SmallInteger,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from sentinel.core.evidence import EVIDENCE_CLASSES
from sentinel.core.ids import uuid7


class Base(DeclarativeBase):
    pass


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid7)


def _created() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


ROLES = ("viewer", "analyst", "lead", "admin")
COMMERCIAL_STATUSES = (
    "ALLOWED",
    "ALLOWED_WITH_OBLIGATIONS",
    "REQUIRES_PAID_PLAN",
    "REQUIRES_AGREEMENT",
    "REVIEW_REQUIRED",
    "PROHIBITED",
)
COMPONENT_KINDS = (
    "library",
    "tool",
    "container_image",
    "data_source",
    "api",
    "dataset",
    "specification",
    "service",
    "model_api",
    "model_weights",
    "node_software",
    "server",
    "runtime",
)
REVIEW_TYPES = (
    "legal_review",
    "paid_plan",
    "written_consent",
    "licence_purchase",
    "operator_acknowledgement",
    "data_processing_agreement",
)
JOB_STATES = (
    "PENDING",
    "QUEUED",
    "RUNNING",
    "RETRY_WAIT",
    "CANCELLING",
    "SUCCEEDED",
    "FAILED",
    "TIMED_OUT",
    "CANCELLED",
    "BLOCKED",
    "STALLED",
)
POOLS = ("ingest", "core", "exec", "ai", "maintenance")
ACTOR_TYPES = ("user", "system", "worker", "ai")
APPROVAL_SUBJECTS = (
    "campaign",
    "scope_decision",
    "program_policy",
    "validation_request",
    "finding_confirmation",
    "report",
    "report_submission",
    "ai_output",
    "protocol_contract",
    "merge_proposal",
)


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


# ADR-036: the operator's usage context. personal_non_commercial_research is the project's configured mode.
USAGE_MODES = ("personal_non_commercial_research", "commercial", "evaluation")
USAGE_MODES_SQL = _in("usage_mode", USAGE_MODES)

# --- Scope and validation vocabularies (ADR-041) ---------------------------------
SCOPE_TESTING = ("permitted", "forbidden", "not_stated")
SCOPE_MEMBERSHIP = ("in_scope", "out_of_scope", "unknown")  # is the contract part of a programme, as its rules say
SCOPE_RESULTS = ("IN_SCOPE", "OUT_OF_SCOPE", "NOT_PERMITTED", "AMBIGUOUS", "STALE", "UNKNOWN")
# There is deliberately no value that means "exploitable on a live target".
VALIDATION_CONCLUSIVE = ("REPRODUCED_LOCALLY", "NOT_REPRODUCED", "INCONCLUSIVE")
VALIDATION_RESULTS = (*VALIDATION_CONCLUSIVE, "ERROR", "TIMED_OUT", "CANCELLED", "BLOCKED")
TEST_ORIGINS = ("fixture", "analyst", "ai_proposal")

# --- Programme and report vocabularies (ADR-042) ---------------------------------------------
PROGRAM_PLATFORMS = ("self_hosted", "cantina", "immunefi", "hackerone", "other")
PROGRAM_STATUSES = ("active", "paused", "closed", "not_stated")
POLICY_STATUSES = ("pending", "approved", "rejected", "withdrawn")
POLICY_CHECKS = ("unchanged", "changed", "unreachable")
PROGRAM_ASSET_TYPES = ("contract_address", "repository", "domain", "other")
REPORT_STATUSES = ("draft", "in_review", "approved", "withdrawn")
REPORT_FORMATS = ("markdown", "json")

# --- Finding and AI vocabularies (ADR-040) --------------------------------------------------
FINDING_STATUSES = (
    "new", "needs_review", "likely_false_positive", "needs_validation", "validated_in_test", "rejected",
    "duplicate_candidate", "report_ready",
)  # fmt: skip
FINDING_RESOLUTIONS = (
    "false_positive", "not_a_security_issue", "intended_behaviour", "accepted_risk", "confirmed_duplicate",
)  # fmt: skip
FINDING_ORIGINS = ("tool", "analyst")
FINDING_SEVERITIES = ("critical", "high", "medium", "low", "informational", "unrated")
FINDING_CONFIDENCES = ("high", "medium", "low", "unknown")
FINDING_EXPLOITABILITY = ("not_assessed", "unlikely", "conditional", "plausible", "demonstrated_in_test")
VALIDATION_STATES = ("NOT_VALIDATED", "REPRODUCED_LOCALLY", "NOT_REPRODUCED", "INCONCLUSIVE", "BLOCKED_BY_SCOPE")
FINDING_CHANGE_FIELDS = ("status", "severity", "confidence", "exploitability", "validation_state")
AI_TASKS = ("finding_review", "pattern_review", "correlation", "test_proposal", "source_review")
AI_RUN_STATUSES = (
    "RUNNING", "COMPLETED", "REFUSED", "BUDGET_EXHAUSTED", "FAILED", "NOT_CONFIGURED", "BLOCKED_BY_POLICY",
)  # fmt: skip
AI_OUTPUT_KINDS = ("TRIAGE_ASSESSMENT", "HYPOTHESIS", "CORRELATION", "TEST_PROPOSAL")
# --- Contract intelligence vocabularies ---------------------------------------------------
VERIFICATION_STATUSES = (
    "VERIFIED_EXACT", "VERIFIED_PARTIAL", "MANUAL_SOURCE", "UNVERIFIED", "PROVIDER_UNAVAILABLE", "NOT_FOUND",
    "BLOCKED_BY_POLICY", "NOT_CHECKED",
)  # fmt: skip
VERIFICATION_ORIGINS = (
    "provider_exact", "provider_partial", "provider_verified", "local_bytecode_exact", "local_bytecode_partial",
    "manual_attested",
)  # fmt: skip
PROXY_STATUSES = ("not_checked", "not_proxy", "proxy", "unknown_no_rpc")
ANALYSIS_READINESS = (
    "NOT_ASSESSED", "READY", "SOURCE_UNAVAILABLE", "INCOMPLETE_METADATA", "NEEDS_REVIEW", "NOT_A_CONTRACT",
    "BLOCKED_BY_POLICY", "STALE_SOURCE",
)  # fmt: skip
SNAPSHOT_MATCH_TYPES = ("exact", "partial", "manual_upload", "local_exact", "local_partial")
SOURCE_LANGUAGES = ("solidity", "vyper", "other")
CONTRACT_EVIDENCE_METHODS = (
    "eip1967_impl_slot", "eip1967_admin_slot", "eip1967_beacon_slot", "eip1822_slot", "eip1167_bytecode",
    "beacon_implementation_call", "upgrade_event", "admin_changed_event", "beacon_upgraded_event",
    "code_hash_observed", "code_hash_change", "creation_receipt", "creation_trace", "cbor_metadata",
    "provider_metadata", "source_change", "relation_change",
)  # fmt: skip
CONTRACT_RELATIONS = (
    "implementation", "admin", "beacon", "minimal_proxy_target", "created_by_factory", "deployed_by", "library_link",
)  # fmt: skip
RELATION_STATUSES = ("current", "historical", "unknown_no_rpc")
TOOL_RUN_STATUSES = (
    "RUNNING", "COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "TIMED_OUT", "TOOL_UNAVAILABLE", "CANCELLED",
)  # fmt: skip
ACQUISITION_OUTCOMES = (
    "ACQUIRED", "DUPLICATE", "UNVERIFIED", "NOT_FOUND", "PROVIDER_UNAVAILABLE", "BLOCKED_BY_POLICY",
)  # fmt: skip


# --- 3.1 Identity, approvals, audit -------------------------------------------------------------


class AppUser(Base):
    __tablename__ = "app_user"
    __table_args__ = (
        CheckConstraint(_in("role", ROLES), name="ck_app_user_role"),
        CheckConstraint("username ~ '^[a-z0-9_.-]{3,64}$'", name="ck_app_user_username"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    username: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    display_name: Mapped[str] = mapped_column(Text, nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(Text, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    failed_login_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _created()
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class UserSession(Base):
    __tablename__ = "user_session"
    __table_args__ = (Index("ix_user_session_active_user", "user_id", postgresql_where=text("revoked_at IS NULL")),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id", ondelete="CASCADE"), nullable=False)
    token_hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False, unique=True)
    csrf_secret_hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = _created()
    last_seen_at: Mapped[datetime] = _created()
    idle_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    absolute_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ip_hash: Mapped[bytes | None] = mapped_column(LargeBinary)
    user_agent_hash: Mapped[bytes | None] = mapped_column(LargeBinary)


class Approval(Base):
    __tablename__ = "approval"
    __table_args__ = (
        CheckConstraint(_in("subject_type", APPROVAL_SUBJECTS), name="ck_approval_subject_type"),
        CheckConstraint("decision IN ('approved', 'rejected')", name="ck_approval_decision"),
        Index("ix_approval_subject", "subject_type", "subject_id", "decided_at"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    subject_type: Mapped[str] = mapped_column(Text, nullable=False)
    subject_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    decision: Mapped[str] = mapped_column(Text, nullable=False)
    # Human-only by construction: NOT NULL FK to app_user.
    approver_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id"), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decided_at: Mapped[datetime] = _created()


class AuditEvent(Base):
    __tablename__ = "audit_event"
    __table_args__ = (
        CheckConstraint(_in("actor_type", ACTOR_TYPES), name="ck_audit_event_actor_type"),
        Index("ix_audit_event_object", "object_type", "object_id"),
        Index("ix_audit_event_occurred_at", "occurred_at"),
        Index("ix_audit_event_actor", "actor_id", "occurred_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    event_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, unique=True, default=uuid7)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    actor_type: Mapped[str] = mapped_column(Text, nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    action: Mapped[str] = mapped_column(Text, nullable=False)
    object_type: Mapped[str] = mapped_column(Text, nullable=False)
    object_id: Mapped[str | None] = mapped_column(Text)
    correlation_id: Mapped[str | None] = mapped_column(Text)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    prev_hash: Mapped[bytes | None] = mapped_column(LargeBinary)
    row_hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)


# --- 3.2 Compliance, providers, artifacts ---------------------------------------------------------


class ComplianceComponent(Base):
    __tablename__ = "compliance_component"
    __table_args__ = (
        CheckConstraint(_in("kind", COMPONENT_KINDS), name="ck_compliance_component_kind"),
        CheckConstraint(_in("commercial_status", COMMERCIAL_STATUSES), name="ck_compliance_component_status"),
        CheckConstraint(
            f"personal_status IS NULL OR {_in('personal_status', COMMERCIAL_STATUSES)}",
            name="ck_compliance_component_personal_status",
        ),
    )

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    upstream_url: Mapped[str | None] = mapped_column(Text)
    licence_spdx: Mapped[str | None] = mapped_column(Text)
    terms_url: Mapped[str | None] = mapped_column(Text)
    terms_version: Mapped[str | None] = mapped_column(Text)
    commercial_status: Mapped[str] = mapped_column(Text, nullable=False)
    evaluation_allowed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    # ADR-036: status under the terms for personal, non-commercial research (NULL = same as commercial_status)
    personal_status: Mapped[str | None] = mapped_column(Text)
    personal_obligations: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    purposes: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    obligations: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    data_handling: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    checked_at: Mapped[date | None] = mapped_column(Date)
    registry_revision: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = _created()


class ComplianceReview(Base):
    __tablename__ = "compliance_review"
    __table_args__ = (CheckConstraint(_in("review_type", REVIEW_TYPES), name="ck_compliance_review_type"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    component_id: Mapped[str] = mapped_column(ForeignKey("compliance_component.id"), nullable=False)
    review_type: Mapped[str] = mapped_column(Text, nullable=False)
    reference: Mapped[str] = mapped_column(Text, nullable=False)
    scope_note: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    valid_from: Mapped[date] = mapped_column(Date, nullable=False)
    valid_until: Mapped[date | None] = mapped_column(Date)
    recorded_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id"), nullable=False)
    created_at: Mapped[datetime] = _created()


class ProviderConfig(Base):
    __tablename__ = "provider_config"
    __table_args__ = (
        CheckConstraint("retention_class IN ('permanent', 'limited', 'no_store')", name="ck_provider_retention"),
    )

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    adapter: Mapped[str] = mapped_column(Text, nullable=False)
    capabilities: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False)
    chain_id: Mapped[int | None] = mapped_column(ForeignKey("chain.id", name="fk_provider_config_chain"))
    component_id: Mapped[str] = mapped_column(ForeignKey("compliance_component.id"), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    base_url: Mapped[str | None] = mapped_column(Text)
    url_secret_ref: Mapped[str | None] = mapped_column(Text)
    secret_refs: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, server_default=text("'{}'"))
    rate_limit_per_sec: Mapped[float] = mapped_column(Numeric, nullable=False, server_default=text("1"))
    daily_quota: Mapped[int | None] = mapped_column(Integer)
    timeout_ms: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("30000"))
    max_response_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("10485760"))
    retention_class: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'limited'"))
    retention_hours: Mapped[int | None] = mapped_column(Integer)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("100"))
    last_health_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_health_status: Mapped[str | None] = mapped_column(Text)
    # Shared circuit breaker across worker processes.
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    circuit_open_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    options: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'"))
    updated_at: Mapped[datetime] = _created()


class ProviderQuotaUsage(Base):
    __tablename__ = "provider_quota_usage"

    provider_id: Mapped[str] = mapped_column(ForeignKey("provider_config.id"), primary_key=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    calls: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    units: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))


class Artifact(Base):
    __tablename__ = "artifact"
    __table_args__ = (CheckConstraint("octet_length(sha256) = 32", name="ck_artifact_sha256_len"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    sha256: Mapped[bytes] = mapped_column(LargeBinary, nullable=False, unique=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    media_type: Mapped[str] = mapped_column(Text, nullable=False)
    storage_backend: Mapped[str] = mapped_column(Text, nullable=False)
    storage_key: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = _created()
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    legal_hold: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))


class RawResponse(Base):
    __tablename__ = "raw_response"
    __table_args__ = (
        CheckConstraint(USAGE_MODES_SQL, name="ck_raw_response_usage_mode"),
        Index("ix_raw_response_lookup", "provider_id", "request_fingerprint", "fetched_at"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    provider_id: Mapped[str] = mapped_column(ForeignKey("provider_config.id"), nullable=False)
    component_id: Mapped[str] = mapped_column(ForeignKey("compliance_component.id"), nullable=False)
    usage_mode: Mapped[str] = mapped_column(Text, nullable=False)
    request_fingerprint: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer)
    content_type: Mapped[str | None] = mapped_column(Text)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    artifact_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("artifact.id"))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error_class: Mapped[str | None] = mapped_column(Text)


# --- 3.3 Jobs ----------------------------------------------------------------------------------------


class Job(Base):
    __tablename__ = "job"
    __table_args__ = (
        UniqueConstraint("job_type", "idempotency_key", name="uq_job_type_idempotency_key"),
        CheckConstraint(_in("state", JOB_STATES), name="ck_job_state"),
        CheckConstraint(_in("pool", POOLS), name="ck_job_pool"),
        CheckConstraint(USAGE_MODES_SQL, name="ck_job_usage_mode"),
        CheckConstraint("attempt_count >= 0 AND max_attempts >= 1", name="ck_job_attempts"),
        Index("ix_job_state_queue", "state", "pool", "priority", "created_at"),
        Index("ix_job_parent", "parent_job_id"),
        Index("ix_job_pipeline", "pipeline_id"),
        Index("ix_job_campaign", "campaign_id", "created_at"),
        Index("ix_job_type_created", "job_type", "created_at"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    job_type: Mapped[str] = mapped_column(Text, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(Text, nullable=False)
    state: Mapped[str] = mapped_column(Text, nullable=False)
    campaign_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("campaign.id", name="fk_job_campaign"))
    parent_job_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("job.id"))
    pipeline_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    stage: Mapped[str | None] = mapped_column(Text)
    pool: Mapped[str] = mapped_column(Text, nullable=False)
    priority: Mapped[int] = mapped_column(SmallInteger, nullable=False, server_default=text("0"))
    input: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    error_class: Mapped[str | None] = mapped_column(Text)
    error_message: Mapped[str | None] = mapped_column(Text)
    blocked_reason: Mapped[str | None] = mapped_column(Text)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id"))
    correlation_id: Mapped[str | None] = mapped_column(Text)
    usage_mode: Mapped[str] = mapped_column(Text, nullable=False)
    procrastinate_job_id: Mapped[int | None] = mapped_column(BigInteger)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()
    queued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = _created()


class JobEvent(Base):
    __tablename__ = "job_event"
    __table_args__ = (Index("ix_job_event_job", "job_id", "id"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("job.id", ondelete="CASCADE"), nullable=False)
    at: Mapped[datetime] = _created()
    attempt_no: Mapped[int] = mapped_column(Integer, nullable=False)
    from_state: Mapped[str | None] = mapped_column(Text)
    to_state: Mapped[str] = mapped_column(Text, nullable=False)
    worker_id: Mapped[str | None] = mapped_column(Text)
    error_class: Mapped[str | None] = mapped_column(Text)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    duration_ms: Mapped[int | None] = mapped_column(Integer)


# --- 3.4-3.7 Chains, discovery, campaigns ----------------------------------------------------------

CONFIDENCE_LEVELS = ("HIGH", "MEDIUM", "LOW", "CONFLICT")
OBSERVATION_METHODS = (
    "seed",
    "registry",
    "factory",
    "event_index",
    "deployment",
    "chain_metadata",
    "provider_listing",
    "operator_target",
    "ai_suggestion",
    "reorg_retraction",  # Insert-only retraction of observations from orphaned blocks
)
OBSERVATION_SUBJECTS = ("protocol", "contract", "protocol_contract", "protocol_chain", "metric", "deployer")
EVIDENCE_TYPES = (
    "official_docs",
    "official_registry",
    "official_factory",
    "seed",
    "deployer_match",
    "provider_listing",
    "operator_assertion",
    "event_heuristic",
    "ai_suggestion",
    "onchain_code",
)
ASSOCIATION_REVIEW_STATUSES = ("candidate", "auto_accepted", "confirmed", "rejected", "conflict")
RESEARCH_ELIGIBILITY = (
    "ELIGIBLE",
    "NEEDS_REVIEW",
    "INSUFFICIENT_EVIDENCE",
    "EVALUATION_ONLY",
    "CHAIN_DISABLED",
    "NOT_A_CONTRACT",
    "EXCLUDED",
)
CONTRACT_KINDS = ("unknown", "eoa", "not_deployed", "contract", "proxy", "implementation", "beacon")
CAMPAIGN_STATUSES = ("draft", "pending_approval", "active", "paused", "expired", "retired")


class Chain(Base):
    __tablename__ = "chain"
    __table_args__ = (CheckConstraint("id > 0", name="ck_chain_id_positive"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)  # EIP-155 chain id
    name: Mapped[str] = mapped_column(Text, nullable=False)
    short_name: Mapped[str | None] = mapped_column(Text)
    chain_label: Mapped[str | None] = mapped_column(Text)
    native_currency_name: Mapped[str | None] = mapped_column(Text)
    native_currency_symbol: Mapped[str | None] = mapped_column(Text)
    native_currency_decimals: Mapped[int | None] = mapped_column(SmallInteger)
    is_testnet: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    capabilities: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, server_default=text("'{}'"))
    extras: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'"))
    source_component_id: Mapped[str] = mapped_column(ForeignKey("compliance_component.id"), nullable=False)
    source_revision: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_discovery_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _created()


class Protocol(Base):
    __tablename__ = "protocol"
    __table_args__ = (
        CheckConstraint(
            "status IN ('candidate', 'active', 'inactive', 'unknown', 'merged')", name="ck_protocol_status"
        ),
        CheckConstraint(_in("confidence", CONFIDENCE_LEVELS), name="ck_protocol_confidence"),
        CheckConstraint("confidence_score BETWEEN 0 AND 100", name="ck_protocol_confidence_score"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    canonical_slug: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str | None] = mapped_column(Text)
    website_url: Mapped[str | None] = mapped_column(Text)
    docs_url: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'candidate'"))
    merged_into_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("protocol.id"))
    confidence: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'LOW'"))
    confidence_score: Mapped[int] = mapped_column(SmallInteger, nullable=False, server_default=text("0"))
    confidence_basis: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'"))
    seed_tier: Mapped[int | None] = mapped_column(SmallInteger)
    first_seen_at: Mapped[datetime] = _created()
    last_seen_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _created()


class Contract(Base):
    """Contract identity (chain_id, address), first with discovery columns only."""

    __tablename__ = "contract"
    __table_args__ = (
        UniqueConstraint("chain_id", "address", name="uq_contract_chain_address"),
        CheckConstraint("octet_length(address) = 20", name="ck_contract_address_len"),
        CheckConstraint(_in("kind", CONTRACT_KINDS), name="ck_contract_kind"),
        CheckConstraint(_in("confidence", CONFIDENCE_LEVELS), name="ck_contract_confidence"),
        CheckConstraint("code_hash IS NULL OR octet_length(code_hash) = 32", name="ck_contract_code_hash_len"),
        CheckConstraint(_in("verification_status", VERIFICATION_STATUSES), name="ck_contract_verification_status"),
        CheckConstraint(
            f"verification_origin IS NULL OR {_in('verification_origin', VERIFICATION_ORIGINS)}",
            name="ck_contract_verification_origin",
        ),
        CheckConstraint(_in("proxy_status", PROXY_STATUSES), name="ck_contract_proxy_status"),
        CheckConstraint(_in("analysis_readiness", ANALYSIS_READINESS), name="ck_contract_analysis_readiness"),
        CheckConstraint("deployer IS NULL OR octet_length(deployer) = 20", name="ck_contract_deployer_len"),
        Index(
            "ix_contract_change_check",
            "next_change_check_at",
            postgresql_where=text("next_change_check_at IS NOT NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    chain_id: Mapped[int] = mapped_column(ForeignKey("chain.id"), nullable=False)
    address: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'unknown'"))
    code_hash: Mapped[bytes | None] = mapped_column(LargeBinary)
    code_checked_block: Mapped[int | None] = mapped_column(BigInteger)
    confidence: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'LOW'"))
    confidence_score: Mapped[int] = mapped_column(SmallInteger, nullable=False, server_default=text("0"))
    confidence_basis: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'"))
    first_seen_at: Mapped[datetime] = _created()
    last_verified_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _created()
    # --- Contract intelligence (migration 0005) -----------------------------------------
    verification_status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'NOT_CHECKED'"))
    verification_origin: Mapped[str | None] = mapped_column(Text)
    latest_snapshot_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("source_snapshot.id", name="fk_contract_latest_snapshot", use_alter=True)
    )
    metadata_hash: Mapped[bytes | None] = mapped_column(LargeBinary)  # CBOR metadata content hash (ipfs/bzzr)
    compiler_hint: Mapped[str | None] = mapped_column(Text)  # e.g. "solc 0.8.20" from CBOR metadata
    deployer: Mapped[bytes | None] = mapped_column(LargeBinary)
    creation_tx: Mapped[bytes | None] = mapped_column(LargeBinary)
    creation_block: Mapped[int | None] = mapped_column(BigInteger)
    proxy_status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'not_checked'"))
    monitor_priority: Mapped[int] = mapped_column(SmallInteger, nullable=False, server_default=text("100"))
    next_change_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    analysis_readiness: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'NOT_ASSESSED'"))
    readiness_reason: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))


class ProtocolContract(Base):
    """A discovered candidate: protocol <-> contract association with evidence, confidence and eligibility."""

    __tablename__ = "protocol_contract"
    __table_args__ = (
        UniqueConstraint("protocol_id", "contract_id", name="uq_protocol_contract"),
        CheckConstraint(_in("evidence_type", EVIDENCE_TYPES), name="ck_protocol_contract_evidence_type"),
        CheckConstraint(_in("confidence", CONFIDENCE_LEVELS), name="ck_protocol_contract_confidence"),
        CheckConstraint("confidence_score BETWEEN 0 AND 100", name="ck_protocol_contract_score"),
        CheckConstraint(_in("review_status", ASSOCIATION_REVIEW_STATUSES), name="ck_protocol_contract_review"),
        CheckConstraint(_in("research_eligibility", RESEARCH_ELIGIBILITY), name="ck_protocol_contract_eligibility"),
        Index("ix_protocol_contract_contract", "contract_id"),
        Index("ix_protocol_contract_eligibility", "research_eligibility", "confidence_score"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    protocol_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("protocol.id"), nullable=False)
    contract_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("contract.id"), nullable=False)
    role: Mapped[str | None] = mapped_column(Text)
    evidence_type: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'LOW'"))
    confidence_score: Mapped[int] = mapped_column(SmallInteger, nullable=False, server_default=text("0"))
    confidence_basis: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'"))
    review_status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'candidate'"))
    research_eligibility: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'INSUFFICIENT_EVIDENCE'")
    )
    eligibility_reason: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id"))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    first_seen_at: Mapped[datetime] = _created()
    last_verified_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _created()


class DiscoveryObservation(Base):
    """Immutable discovery fact with provenance (insert-only; no UPDATE path exists in the repository layer)."""

    __tablename__ = "discovery_observation"
    __table_args__ = (
        CheckConstraint(_in("method", OBSERVATION_METHODS), name="ck_observation_method"),
        CheckConstraint(_in("subject_type", OBSERVATION_SUBJECTS), name="ck_observation_subject"),
        CheckConstraint(
            f"evidence_type IS NULL OR {_in('evidence_type', EVIDENCE_TYPES)}", name="ck_observation_evidence_type"
        ),
        CheckConstraint(USAGE_MODES_SQL, name="ck_observation_usage_mode"),
        CheckConstraint(_in("evidence_class", EVIDENCE_CLASSES), name="ck_observation_evidence_class"),
        CheckConstraint("octet_length(dedup_key) = 32", name="ck_observation_dedup_len"),
        Index("ix_observation_protocol", "protocol_id", "observed_at"),
        Index("ix_observation_contract", "contract_id", "observed_at"),
        Index("ix_observation_method", "method", "observed_at"),
        Index("ix_observation_watch", "chain_id", "watch_key", "block_number"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    dedup_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False, unique=True)
    method: Mapped[str] = mapped_column(Text, nullable=False)
    subject_type: Mapped[str] = mapped_column(Text, nullable=False)
    protocol_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("protocol.id"))
    contract_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("contract.id"))
    chain_id: Mapped[int | None] = mapped_column(ForeignKey("chain.id"))
    claim: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    evidence_type: Mapped[str | None] = mapped_column(Text)
    evidence_class: Mapped[str] = mapped_column(Text, nullable=False)  # core/evidence.py (ADR-036)
    watch_key: Mapped[str | None] = mapped_column(Text)
    block_number: Mapped[int | None] = mapped_column(BigInteger)
    block_hash: Mapped[bytes | None] = mapped_column(LargeBinary)
    tx_hash: Mapped[bytes | None] = mapped_column(LargeBinary)
    log_index: Mapped[int | None] = mapped_column(Integer)
    observed_at: Mapped[datetime] = _created()
    source_component_id: Mapped[str] = mapped_column(ForeignKey("compliance_component.id"), nullable=False)
    provider_id: Mapped[str | None] = mapped_column(ForeignKey("provider_config.id"))
    usage_mode: Mapped[str] = mapped_column(Text, nullable=False)
    raw_response_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("raw_response.id"))
    campaign_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("campaign.id"))
    job_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("job.id"))


class IndexerCursor(Base):
    __tablename__ = "indexer_cursor"
    __table_args__ = (
        UniqueConstraint("chain_id", "provider_id", "watch_key", name="uq_indexer_cursor"),
        CheckConstraint("mode IN ('finalized', 'safe', 'depth')", name="ck_indexer_cursor_mode"),
        CheckConstraint("status IN ('active', 'paused', 'error')", name="ck_indexer_cursor_status"),
        CheckConstraint("last_block >= -1", name="ck_indexer_cursor_block"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    chain_id: Mapped[int] = mapped_column(ForeignKey("chain.id"), nullable=False)
    provider_id: Mapped[str] = mapped_column(ForeignKey("provider_config.id"), nullable=False)
    watch_key: Mapped[str] = mapped_column(Text, nullable=False)
    last_block: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_block_hash: Mapped[bytes | None] = mapped_column(LargeBinary)
    # Recent (block, hash) checkpoints, newest last: the reorg check walks back to the newest one still canonical.
    checkpoints: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'"))
    mode: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'finalized'"))
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'active'"))
    status_reason: Mapped[str | None] = mapped_column(Text)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _created()


class Campaign(Base):
    __tablename__ = "campaign"
    __table_args__ = (
        CheckConstraint(_in("status", CAMPAIGN_STATUSES), name="ck_campaign_status"),
        CheckConstraint(USAGE_MODES_SQL, name="ck_campaign_usage_mode"),
        CheckConstraint("cadence_minutes BETWEEN 5 AND 10080", name="ck_campaign_cadence"),
        Index("ix_campaign_due", "status", "next_run_at"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'draft'"))
    usage_mode: Mapped[str] = mapped_column(Text, nullable=False)
    chains: Mapped[list[int]] = mapped_column(ARRAY(Integer), nullable=False)
    discovery_methods: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False)
    provider_allowlist: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False)
    sources: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'"))
    block_ranges: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'"))
    budgets: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'"))
    cadence_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    policy_revision: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    approval_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("approval.id"))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _created()


# --- 3.6 Contract intelligence (migration 0005) ---------------------------------------------------------


class SourceSnapshot(Base):
    """Immutable, content-addressed source bundle of one contract (never updated; superseded by a newer one)."""

    __tablename__ = "source_snapshot"
    __table_args__ = (
        UniqueConstraint("contract_id", "bundle_sha256", name="uq_source_snapshot_bundle"),
        CheckConstraint(_in("match_type", SNAPSHOT_MATCH_TYPES), name="ck_snapshot_match_type"),
        CheckConstraint(_in("verification_origin", VERIFICATION_ORIGINS), name="ck_snapshot_verification_origin"),
        CheckConstraint(_in("language", SOURCE_LANGUAGES), name="ck_snapshot_language"),
        CheckConstraint("octet_length(bundle_sha256) = 32", name="ck_snapshot_bundle_len"),
        CheckConstraint(USAGE_MODES_SQL, name="ck_snapshot_usage_mode"),
        Index("ix_source_snapshot_contract", "contract_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    contract_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("contract.id"), nullable=False)
    match_type: Mapped[str] = mapped_column(Text, nullable=False)
    verification_origin: Mapped[str] = mapped_column(Text, nullable=False)
    language: Mapped[str] = mapped_column(Text, nullable=False)
    compiler_version: Mapped[str | None] = mapped_column(Text)
    compiler_settings: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'"))
    contract_name: Mapped[str | None] = mapped_column(Text)
    fully_qualified_name: Mapped[str | None] = mapped_column(Text)
    abi_artifact_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("artifact.id"))
    abi_entry_count: Mapped[int | None] = mapped_column(Integer)
    bundle_sha256: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    file_count: Mapped[int] = mapped_column(Integer, nullable=False)
    total_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    dependency_graph: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'"))
    declared_licenses: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, server_default=text("'{}'"))
    diff_artifact_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("artifact.id"))
    supersedes_snapshot_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("source_snapshot.id"))
    source_component_id: Mapped[str] = mapped_column(ForeignKey("compliance_component.id"), nullable=False)
    provider_id: Mapped[str | None] = mapped_column(ForeignKey("provider_config.id"))
    usage_mode: Mapped[str] = mapped_column(Text, nullable=False)
    retrieval_url: Mapped[str | None] = mapped_column(Text)
    attestation: Mapped[str | None] = mapped_column(Text)  # operator's statement of the right to use uploaded source
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id"))
    job_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("job.id"))
    created_at: Mapped[datetime] = _created()


class SourceFile(Base):
    __tablename__ = "source_file"
    __table_args__ = (
        UniqueConstraint("snapshot_id", "path", name="uq_source_file_path"),
        CheckConstraint("octet_length(sha256) = 32", name="ck_source_file_sha256_len"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    snapshot_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("source_snapshot.id"), nullable=False)
    path: Mapped[str] = mapped_column(Text, nullable=False)
    artifact_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("artifact.id"), nullable=False)
    sha256: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    spdx_license_id: Mapped[str | None] = mapped_column(Text)  # declared in the file: data, not trusted


class ContractEvidence(Base):
    """Insert-only evidence about a contract (proxy slots, bytecode patterns, code hashes, provider metadata)."""

    __tablename__ = "contract_evidence"
    __table_args__ = (
        CheckConstraint(_in("method", CONTRACT_EVIDENCE_METHODS), name="ck_contract_evidence_method"),
        CheckConstraint(_in("evidence_class", EVIDENCE_CLASSES), name="ck_contract_evidence_class"),
        CheckConstraint(USAGE_MODES_SQL, name="ck_contract_evidence_usage_mode"),
        CheckConstraint(
            "decoded_address IS NULL OR octet_length(decoded_address) = 20", name="ck_contract_evidence_address_len"
        ),
        Index("ix_contract_evidence_contract", "contract_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    contract_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("contract.id"), nullable=False)
    method: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_class: Mapped[str] = mapped_column(Text, nullable=False)
    block_number: Mapped[int | None] = mapped_column(BigInteger)
    block_hash: Mapped[bytes | None] = mapped_column(LargeBinary)
    tx_hash: Mapped[bytes | None] = mapped_column(LargeBinary)
    log_index: Mapped[int | None] = mapped_column(Integer)
    raw_value: Mapped[bytes | None] = mapped_column(LargeBinary)
    decoded_address: Mapped[bytes | None] = mapped_column(LargeBinary)
    detail: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'"))
    source_component_id: Mapped[str] = mapped_column(ForeignKey("compliance_component.id"), nullable=False)
    provider_id: Mapped[str | None] = mapped_column(ForeignKey("provider_config.id"))
    usage_mode: Mapped[str] = mapped_column(Text, nullable=False)
    job_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("job.id"))
    created_at: Mapped[datetime] = _created()


class ContractRelation(Base):
    """Evidence-backed relation between two contracts (proxy -> implementation, ...); status current/historical."""

    __tablename__ = "contract_relation"
    __table_args__ = (
        UniqueConstraint(
            "from_contract_id", "relation", "to_contract_id", "observed_at", name="uq_contract_relation_observed"
        ),
        CheckConstraint(_in("relation", CONTRACT_RELATIONS), name="ck_contract_relation_kind"),
        CheckConstraint(_in("status", RELATION_STATUSES), name="ck_contract_relation_status"),
        CheckConstraint("confidence IN ('high', 'medium', 'low')", name="ck_contract_relation_confidence"),
        CheckConstraint("cardinality(evidence_ids) >= 1", name="ck_contract_relation_has_evidence"),
        Index("ix_contract_relation_from", "from_contract_id", "status"),
        Index("ix_contract_relation_to", "to_contract_id"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    from_contract_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("contract.id"), nullable=False)
    to_contract_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("contract.id"), nullable=False)
    relation: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_ids: Mapped[list[uuid.UUID]] = mapped_column(ARRAY(UUID(as_uuid=True)), nullable=False)
    confidence: Mapped[str] = mapped_column(Text, nullable=False)
    valid_from_block: Mapped[int | None] = mapped_column(BigInteger)
    valid_to_block: Mapped[int | None] = mapped_column(BigInteger)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SourceAcquisition(Base):
    """One run of the acquisition chain for a contract: every provider attempt, including blocked ones."""

    __tablename__ = "source_acquisition"
    __table_args__ = (
        CheckConstraint(_in("outcome", ACQUISITION_OUTCOMES), name="ck_source_acquisition_outcome"),
        Index("ix_source_acquisition_contract", "contract_id", "started_at"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    contract_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("contract.id"), nullable=False)
    outcome: Mapped[str] = mapped_column(Text, nullable=False)
    snapshot_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("source_snapshot.id"))
    attempts: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'"))
    blocked_providers: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'"))
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id"))
    job_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("job.id"))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


# --- 3.8 Analysis (migration 0006) ----------------------------------------------------------------------


class ToolRun(Base):
    """One analyzer run over one immutable snapshot, including runs that could not start."""

    __tablename__ = "tool_run"
    __table_args__ = (
        CheckConstraint(_in("status", TOOL_RUN_STATUSES), name="ck_tool_run_status"),
        CheckConstraint(
            "isolation IN ('none', 'limited_process', 'container', 'appcontainer')", name="ck_tool_run_isolation"
        ),
        CheckConstraint("isolation <> 'appcontainer' OR image_digest IS NOT NULL", name="ck_tool_run_pinned_tools"),
        CheckConstraint(USAGE_MODES_SQL, name="ck_tool_run_usage_mode"),
        CheckConstraint("octet_length(input_bundle_sha256) = 32", name="ck_tool_run_input_len"),
        CheckConstraint(
            "finding_count = 0 OR status IN ('COMPLETED', 'COMPLETED_WITH_ERRORS')",
            name="ck_tool_run_no_phantom_findings",
        ),
        Index("ix_tool_run_snapshot", "snapshot_id", "started_at"),
        Index("ix_tool_run_job", "job_id"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("job.id"), nullable=False)
    snapshot_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("source_snapshot.id"), nullable=False)
    input_bundle_sha256: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    profile_id: Mapped[str] = mapped_column(Text, nullable=False)
    tool: Mapped[str] = mapped_column(Text, nullable=False)
    tool_version: Mapped[str | None] = mapped_column(Text)
    image_digest: Mapped[str | None] = mapped_column(Text)  # isolated tier only
    argv: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    isolation: Mapped[str] = mapped_column(Text, nullable=False)
    limits: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    status_reason: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    error_class: Mapped[str | None] = mapped_column(Text)
    exit_code: Mapped[int | None] = mapped_column(BigInteger)  # Windows exit codes are unsigned 32-bit
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    cpu_seconds: Mapped[float | None] = mapped_column(Numeric)
    max_rss_bytes: Mapped[int | None] = mapped_column(BigInteger)
    output_truncated: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    stdout_artifact_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("artifact.id"))
    stderr_artifact_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("artifact.id"))
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    usage_mode: Mapped[str] = mapped_column(Text, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ToolFinding(Base):
    """One warning exactly as a tool reported it (insert-only). NOT a validated vulnerability; see Finding."""

    __tablename__ = "tool_finding"
    __table_args__ = (
        CheckConstraint("octet_length(fingerprint) = 32", name="ck_tool_finding_fingerprint_len"),
        Index("ix_tool_finding_run", "tool_run_id", "id"),
        Index("ix_tool_finding_fingerprint", "fingerprint"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    tool_run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tool_run.id"), nullable=False)
    detector_id: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(Text, nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)  # untrusted tool text
    tool_severity: Mapped[str] = mapped_column(Text, nullable=False)  # as reported by the tool
    tool_confidence: Mapped[str] = mapped_column(Text, nullable=False)
    locations: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    excerpt: Mapped[str] = mapped_column(Text, nullable=False)  # cited lines, taken from the snapshot
    fingerprint: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    raw: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)


# --- 3.9 Findings, triage and AI research (migration 0007) -----------------------------------------------


class Finding(Base):
    """One normalized, deduplicated claim about one source version. Not a confirmed vulnerability (ADR-040).

    ``dedup_key`` hashes contract, rule, file, function, code text and occurrence. Together with ``snapshot_id``
    (an immutable, content-addressed source version) it identifies the finding; without it, it links versions.
    Status, severity, confidence, exploitability and validation are independent columns.
    """

    __tablename__ = "finding"
    __table_args__ = (
        UniqueConstraint("snapshot_id", "dedup_key", name="uq_finding_snapshot_key"),
        CheckConstraint("octet_length(dedup_key) = 32 AND octet_length(code_key) = 32", name="ck_finding_key_len"),
        CheckConstraint(_in("origin", FINDING_ORIGINS), name="ck_finding_origin"),
        CheckConstraint("origin = 'tool' OR created_by IS NOT NULL", name="ck_finding_author"),
        CheckConstraint(_in("status", FINDING_STATUSES), name="ck_finding_status"),
        CheckConstraint(_in("severity", FINDING_SEVERITIES), name="ck_finding_severity"),
        CheckConstraint(_in("confidence", FINDING_CONFIDENCES), name="ck_finding_confidence"),
        CheckConstraint(_in("exploitability", FINDING_EXPLOITABILITY), name="ck_finding_exploitability"),
        CheckConstraint(_in("validation_state", VALIDATION_STATES), name="ck_finding_validation_state"),
        CheckConstraint(
            f"resolution IS NULL OR {_in('resolution', FINDING_RESOLUTIONS)}", name="ck_finding_resolution"
        ),
        CheckConstraint("(status = 'rejected') = (resolution IS NOT NULL)", name="ck_finding_rejected_has_resolution"),
        CheckConstraint(
            "version_state IS NULL OR version_state IN ('new_in_version', 'still_present')",
            name="ck_finding_version_state",
        ),
        CheckConstraint(
            "next_version_state IS NULL OR next_version_state IN ('still_present', 'not_seen_in_new_version')",
            name="ck_finding_next_version_state",
        ),
        # Nothing but a local reproduction can make a finding "validated" or "demonstrated".
        CheckConstraint(
            "validation_state = 'REPRODUCED_LOCALLY' OR (status NOT IN ('validated_in_test', 'report_ready') "
            "AND exploitability <> 'demonstrated_in_test')",
            name="ck_finding_validated_needs_reproduction",
        ),
        # A validation state is only ever the recorded result of one validation run of exactly this finding: the three
        # columns must exist together in validation_run. Runs of demonstration fixtures cannot be referenced.
        ForeignKeyConstraint(
            ["validation_run_id", "id", "validation_state"],
            ["validation_run.id", "validation_run.validated_finding_id", "validation_run.result"],
            name="fk_finding_validation_result",
            use_alter=True,
        ),
        CheckConstraint(
            f"({_in('validation_state', VALIDATION_CONCLUSIVE)}) = (validation_run_id IS NOT NULL)",
            name="ck_finding_validation_has_run",
        ),
        CheckConstraint("duplicate_of_id IS NULL OR duplicate_of_id <> id", name="ck_finding_not_its_own_duplicate"),
        CheckConstraint("priority BETWEEN 0 AND 100", name="ck_finding_priority"),
        CheckConstraint("priority_band IN ('high', 'medium', 'low')", name="ck_finding_priority_band"),
        Index("ix_finding_queue", text("priority DESC"), "id"),
        Index("ix_finding_contract", "contract_id", "status"),
        Index("ix_finding_dedup_key", "dedup_key"),
        Index("ix_finding_code_key", "code_key"),
        Index("ix_finding_duplicate_of", "duplicate_of_id"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    contract_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("contract.id"), nullable=False)
    snapshot_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("source_snapshot.id"), nullable=False)
    predecessor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("finding.id"))  # same key, previous version
    dedup_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    code_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)  # same rule + code in any contract
    origin: Mapped[str] = mapped_column(Text, nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id"))
    rule_id: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(Text, nullable=False)
    taxonomy_refs: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, server_default=text("'{}'"))
    title: Mapped[str] = mapped_column(Text, nullable=False)
    path: Mapped[str | None] = mapped_column(Text)  # NULL: no tool gave a usable location
    line_start: Mapped[int | None] = mapped_column(Integer)
    line_end: Mapped[int | None] = mapped_column(Integer)
    contract_name: Mapped[str | None] = mapped_column(Text)
    function_name: Mapped[str | None] = mapped_column(Text)
    excerpt: Mapped[str] = mapped_column(Text, nullable=False)  # from the stored source, never from a tool
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'new'"))
    resolution: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'unrated'"))
    severity_basis: Mapped[dict[str, Any] | None] = mapped_column(JSONB)  # {impact, likelihood, rubric_revision}
    confidence: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'unknown'"))
    confidence_by_analyst: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    exploitability: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'not_assessed'"))
    validation_state: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'NOT_VALIDATED'"))
    validation_run_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    version_state: Mapped[str | None] = mapped_column(Text)  # against the previous version; NULL = not comparable
    next_version_state: Mapped[str | None] = mapped_column(Text)  # against the version that superseded this one
    duplicate_of_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("finding.id"))
    priority: Mapped[int] = mapped_column(SmallInteger, nullable=False, server_default=text("0"))
    priority_band: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'low'"))
    priority_reasons: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'"))
    rules_revision: Mapped[str] = mapped_column(Text, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))  # optimistic locking
    first_detected_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _created()


class FindingSource(Base):
    """Insert-only link from a finding to every tool warning it was made from (and through it to the tool run)."""

    __tablename__ = "finding_source"
    __table_args__ = (Index("ix_finding_source_finding", "finding_id"),)

    tool_finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tool_finding.id"), primary_key=True)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("finding.id"), nullable=False)
    linked_at: Mapped[datetime] = _created()


class FindingChange(Base):
    """Insert-only history of every human decision on a finding. ``changed_by`` is always a user."""

    __tablename__ = "finding_change"
    __table_args__ = (
        CheckConstraint(_in("field", FINDING_CHANGE_FIELDS), name="ck_finding_change_field"),
        CheckConstraint("length(btrim(reason)) > 0", name="ck_finding_change_reason"),
        Index("ix_finding_change_finding", "finding_id", "id"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("finding.id"), nullable=False)
    field: Mapped[str] = mapped_column(Text, nullable=False)
    from_value: Mapped[str | None] = mapped_column(Text)
    to_value: Mapped[str | None] = mapped_column(Text)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    detail: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'"))
    evidence_refs: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'"))
    ai_output_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("ai_output.id"))  # accepted proposal, if any
    approval_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("approval.id"))
    changed_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id"), nullable=False)
    changed_at: Mapped[datetime] = _created()


class FindingAnnotation(Base):
    __tablename__ = "finding_annotation"
    __table_args__ = (
        CheckConstraint("kind IN ('ANALYST_NOTE', 'EVIDENCE_GAP')", name="ck_finding_annotation_kind"),
        CheckConstraint(
            "(resolved_at IS NULL) = (resolved_by IS NULL) AND (resolved_at IS NULL OR kind = 'EVIDENCE_GAP')",
            name="ck_finding_annotation_resolution",
        ),
        Index("ix_finding_annotation_finding", "finding_id", "id"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("finding.id"), nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_refs: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'"))
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    resolved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id"))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolution_note: Mapped[str | None] = mapped_column(Text)


class FindingLink(Base):
    """A human-made connection between two findings. Both keep their own evidence and status."""

    __tablename__ = "finding_link"
    __table_args__ = (
        UniqueConstraint("finding_a_id", "finding_b_id", "kind", name="uq_finding_link"),
        CheckConstraint("finding_a_id < finding_b_id", name="ck_finding_link_order"),
        CheckConstraint("kind IN ('same_root_cause', 'related')", name="ck_finding_link_kind"),
        Index("ix_finding_link_b", "finding_b_id"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    finding_a_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("finding.id"), nullable=False)
    finding_b_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("finding.id"), nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    ai_output_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("ai_output.id"))
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id"), nullable=False)
    created_at: Mapped[datetime] = _created()


class KnownIssueMatch(Base):
    """A possibly matching public issue or audit finding, entered by an analyst. Never changes a finding's status."""

    __tablename__ = "known_issue_match"
    __table_args__ = (
        UniqueConstraint("finding_id", "source_url", name="uq_known_issue_match"),
        CheckConstraint("review_status IN ('candidate', 'confirmed', 'dismissed')", name="ck_known_issue_review"),
        CheckConstraint(
            "(review_status = 'candidate') = (reviewed_by IS NULL)", name="ck_known_issue_reviewed_by_human"
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("finding.id"), nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    source_name: Mapped[str] = mapped_column(Text, nullable=False)
    source_url: Mapped[str] = mapped_column(Text, nullable=False)  # shown as text; Sentinel never fetches it
    published_on: Mapped[date] = mapped_column(Date, nullable=False)
    match_basis: Mapped[str] = mapped_column(Text, nullable=False)
    review_status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'candidate'"))
    review_reason: Mapped[str | None] = mapped_column(Text)
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id"))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id"), nullable=False)
    created_at: Mapped[datetime] = _created()


class AiRun(Base):
    """One bounded model run, including runs that sent nothing (not configured, blocked by policy)."""

    __tablename__ = "ai_run"
    __table_args__ = (
        CheckConstraint(_in("task", AI_TASKS), name="ck_ai_run_task"),
        CheckConstraint(_in("status", AI_RUN_STATUSES), name="ck_ai_run_status"),
        CheckConstraint("(task = 'source_review') = (finding_id IS NULL)", name="ck_ai_run_subject"),
        CheckConstraint("cost_usd >= 0", name="ck_ai_run_cost"),
        Index("ix_ai_run_finding", "finding_id", "started_at"),
        Index("ix_ai_run_snapshot", "snapshot_id", "started_at"),
        Index("ix_ai_run_started", "started_at"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("job.id"), nullable=False)
    snapshot_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("source_snapshot.id"), nullable=False)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("finding.id"))  # None: the whole source version
    task: Mapped[str] = mapped_column(Text, nullable=False)
    provider_id: Mapped[str] = mapped_column(Text, nullable=False)
    model_id: Mapped[str | None] = mapped_column(Text)
    prompt_version: Mapped[str] = mapped_column(Text, nullable=False)
    input_component_ids: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False)
    flow_policy_decision: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'"))
    turns: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    input_tokens: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    output_tokens: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    cost_usd: Mapped[Decimal] = mapped_column(Numeric(12, 6), nullable=False, server_default=text("0"))  # list price
    status: Mapped[str] = mapped_column(Text, nullable=False)
    status_reason: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    transcript_artifact_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("artifact.id"))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AiOutput(Base):
    """A model's proposal. Never evidence, never a decision: a human accepts or rejects it."""

    __tablename__ = "ai_output"
    __table_args__ = (
        CheckConstraint(_in("kind", AI_OUTPUT_KINDS), name="ck_ai_output_kind"),
        CheckConstraint("verifier_status IN ('PASSED', 'REJECTED_BY_VERIFIER')", name="ck_ai_output_verifier"),
        CheckConstraint("review_status IN ('proposed', 'accepted', 'rejected')", name="ck_ai_output_review"),
        CheckConstraint("(review_status = 'proposed') = (reviewed_by IS NULL)", name="ck_ai_output_reviewed_by_human"),
        CheckConstraint(
            "review_status <> 'accepted' OR verifier_status = 'PASSED'", name="ck_ai_output_accept_needs_verifier"
        ),
        Index("ix_ai_output_finding", "finding_id", "id"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    ai_run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("ai_run.id"), nullable=False)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("finding.id"))
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    verifier_status: Mapped[str] = mapped_column(Text, nullable=False)
    verifier_problems: Mapped[list[str]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'"))
    review_status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'proposed'"))
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id"))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = _created()


def owned_by_sentinel(name: str | None, type_: str, parent_names: dict[str, str | None]) -> bool:
    """Alembic ``include_name`` hook: autogenerate/check only Sentinel's tables.

    Procrastinate's schema is created verbatim by migration 0002 from the pinned library and alembic_version is
    Alembic's own; comparing them against ``Base.metadata`` would propose dropping them.
    """
    table = parent_names.get("table_name") or (name if type_ == "table" else None) or ""
    return not table.startswith("procrastinate") and table != "alembic_version"


# --- Scope and validation (ADR-041) --------------------------------------------------------------------------


class BountyProgram(Base):
    """Identity of a disclosure programme. Everything its rules say is in the versions (``program_policy``)."""

    __tablename__ = "bounty_program"
    __table_args__ = (CheckConstraint(_in("platform", PROGRAM_PLATFORMS), name="ck_bounty_program_platform"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    slug: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    operator: Mapped[str] = mapped_column(Text, nullable=False)  # who runs the programme and owns the assets
    platform: Mapped[str] = mapped_column(Text, nullable=False)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id"), nullable=False)
    created_at: Mapped[datetime] = _created()


class ProgramPolicy(Base):
    """One version of a programme's published rules, as a person read them in the official source, in own words.

    Being public is not authorization. A version permits something only after a lead other than its author approved it,
    while it is the newest one and was read again recently; an exclusion counts from the moment it is recorded. The
    content never changes (trigger); a changed page becomes a new version.
    """

    __tablename__ = "program_policy"
    __table_args__ = (
        UniqueConstraint("program_id", "version", name="uq_program_policy_version"),
        CheckConstraint("version >= 1", name="ck_program_policy_version"),
        CheckConstraint("source_url LIKE 'https://%'", name="ck_program_policy_source"),
        CheckConstraint("octet_length(content_sha256) = 32", name="ck_program_policy_hash"),
        CheckConstraint("origin IN ('operator', 'catalog')", name="ck_program_policy_origin"),
        CheckConstraint(_in("program_status", PROGRAM_STATUSES), name="ck_program_policy_program_status"),
        CheckConstraint(_in("status", POLICY_STATUSES), name="ck_program_policy_status"),
        *(
            CheckConstraint(_in(f"{kind}_testing", SCOPE_TESTING), name=f"ck_program_policy_{kind}_testing")
            for kind in ("local", "fork", "testnet", "mainnet")
        ),
        CheckConstraint(
            "status NOT IN ('approved', 'rejected') OR approval_id IS NOT NULL",
            name="ck_program_policy_decided_by_human",
        ),
        CheckConstraint(
            "valid_until > checked_at AND valid_until <= checked_at + interval '90 days'",
            name="ck_program_policy_validity",
        ),
        CheckConstraint("(status = 'withdrawn') = (withdrawn_by IS NOT NULL)", name="ck_program_policy_withdrawn"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    program_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("bounty_program.id"), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    source_url: Mapped[str] = mapped_column(Text, nullable=False)  # the official page that was read
    source_version: Mapped[str | None] = mapped_column(Text)  # version or date printed there; NULL: none printed
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    valid_until: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    program_status: Mapped[str] = mapped_column(Text, nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    accepted_classes: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False)
    excluded_classes: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False)
    local_testing: Mapped[str] = mapped_column(Text, nullable=False)  # without any contact to a live system
    fork_testing: Mapped[str] = mapped_column(Text, nullable=False)
    testnet_testing: Mapped[str] = mapped_column(Text, nullable=False)
    mainnet_testing: Mapped[str] = mapped_column(Text, nullable=False)
    testing_notes: Mapped[str] = mapped_column(Text, nullable=False)
    severity_rules: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)  # [{level, criteria}]
    severity_notes: Mapped[str] = mapped_column(Text, nullable=False)
    disclosure_channel: Mapped[str] = mapped_column(Text, nullable=False)
    disclosure_rules: Mapped[str] = mapped_column(Text, nullable=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    origin: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)  # rules and assets, without the dates
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'pending'"))
    approval_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("approval.id"))
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    withdrawn_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id"))
    withdrawn_reason: Mapped[str | None] = mapped_column(Text)


class ProgramAsset(Base):
    """One eligible or excluded asset of a version. Only ``contract_address`` can ever match a contract."""

    __tablename__ = "program_asset"
    __table_args__ = (
        CheckConstraint(_in("asset_type", PROGRAM_ASSET_TYPES), name="ck_program_asset_type"),
        CheckConstraint(
            "(asset_type = 'contract_address') = (chain_id IS NOT NULL AND address IS NOT NULL) "
            "AND (address IS NULL OR octet_length(address) = 20) AND (address IS NULL) = (chain_id IS NULL)",
            name="ck_program_asset_address",
        ),
        CheckConstraint("(asset_type = 'contract_address') = (identifier IS NULL)", name="ck_program_asset_identifier"),
        Index("ix_program_asset_address", "chain_id", "address"),
        Index("ix_program_asset_policy", "policy_id"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    policy_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("program_policy.id"), nullable=False)
    asset_type: Mapped[str] = mapped_column(Text, nullable=False)
    in_scope: Mapped[bool] = mapped_column(Boolean, nullable=False)
    label: Mapped[str] = mapped_column(Text, nullable=False)  # as named by the programme
    chain_id: Mapped[int | None] = mapped_column(ForeignKey("chain.id"))
    address: Mapped[bytes | None] = mapped_column(LargeBinary)
    identifier: Mapped[str | None] = mapped_column(Text)  # repository, domain or description
    source_note: Mapped[str] = mapped_column(Text, nullable=False)  # where the source says so


class PolicyCheck(Base):
    """Insert-only: somebody opened the official source again and compared it with a stored version."""

    __tablename__ = "policy_check"
    __table_args__ = (
        CheckConstraint(_in("outcome", POLICY_CHECKS), name="ck_policy_check_outcome"),
        Index("ix_policy_check_policy", "policy_id", "checked_at"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    policy_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("program_policy.id"), nullable=False)
    outcome: Mapped[str] = mapped_column(Text, nullable=False)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False)
    checked_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id"), nullable=False)
    created_at: Mapped[datetime] = _created()


class ScopeDecision(Base):
    """Insert-only answer of the scope gate at one moment. Only IN_SCOPE lets a target validation continue."""

    __tablename__ = "scope_decision"
    __table_args__ = (
        CheckConstraint(_in("result", SCOPE_RESULTS), name="ck_scope_decision_result"),
        CheckConstraint("stage IN ('request', 'execution', 'report')", name="ck_scope_decision_stage"),
        CheckConstraint(_in("membership", SCOPE_MEMBERSHIP), name="ck_scope_decision_membership"),
        CheckConstraint("result <> 'IN_SCOPE' OR membership = 'in_scope'", name="ck_scope_decision_in_scope"),
        CheckConstraint("membership = 'unknown' OR cardinality(policy_ids) > 0", name="ck_scope_decision_has_basis"),
        UniqueConstraint("id", "result", name="uq_scope_decision_result"),
        UniqueConstraint("id", "membership", name="uq_scope_decision_membership"),
        Index("ix_scope_decision_contract", "contract_id", "decided_at"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    contract_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("contract.id"), nullable=False)
    stage: Mapped[str] = mapped_column(Text, nullable=False)
    result: Mapped[str] = mapped_column(Text, nullable=False)  # may a local test run?
    membership: Mapped[str] = mapped_column(Text, nullable=False)  # in_scope | out_of_scope | unknown
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    program_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("bounty_program.id"))  # asked for one programme
    policy_ids: Mapped[list[uuid.UUID]] = mapped_column(ARRAY(UUID(as_uuid=True)), nullable=False)
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ValidationRun(Base):
    """One requested local test. ``result`` is NULL until it ended; the job carries the progress.

    The constraints make three false statements impossible to store: a live or broadcast environment, an outcome
    without isolation and evidence, and an outcome for a target that was not in scope. Final rows cannot be changed
    (trigger). A fixture run may name a finding but has no ``validated_finding_id``: it shows a pattern, not the target.
    """

    __tablename__ = "validation_run"
    __table_args__ = (
        CheckConstraint(
            "(subject_kind = 'fixture' AND fixture_id IS NOT NULL AND fixture_sha256 IS NOT NULL "
            "AND octet_length(fixture_sha256) = 32 "
            "AND snapshot_id IS NULL AND validated_finding_id IS NULL AND scope_decision_id IS NULL "
            "AND test_origin = 'fixture') OR "
            "(subject_kind = 'target' AND fixture_id IS NULL AND fixture_sha256 IS NULL AND snapshot_id IS NOT NULL "
            "AND finding_id IS NOT NULL AND validated_finding_id IS NOT DISTINCT FROM finding_id "
            "AND scope_decision_id IS NOT NULL AND scope_result IS NOT NULL AND test_origin <> 'fixture')",
            name="ck_validation_run_subject",
        ),
        CheckConstraint(_in("test_origin", TEST_ORIGINS), name="ck_validation_run_test_origin"),
        CheckConstraint("(test_origin = 'ai_proposal') = (ai_output_id IS NOT NULL)", name="ck_validation_run_ai"),
        CheckConstraint("environment = 'LOCAL_EPHEMERAL_CHAIN'", name="ck_validation_run_environment"),
        CheckConstraint("network = 'none' AND broadcast = false", name="ck_validation_run_never_live"),
        CheckConstraint("isolation IN ('none', 'container', 'appcontainer')", name="ck_validation_run_isolation"),
        CheckConstraint("isolation <> 'appcontainer' OR subject_kind = 'fixture'", name="ck_validation_run_owned_only"),
        CheckConstraint(f"result IS NULL OR {_in('result', VALIDATION_RESULTS)}", name="ck_validation_run_result"),
        CheckConstraint("(result IS NULL) = (finished_at IS NULL)", name="ck_validation_run_finished"),
        CheckConstraint(
            f"result IS NULL OR result NOT IN ({', '.join(repr(r) for r in VALIDATION_CONCLUSIVE)}) OR "
            "(isolation IN ('container', 'appcontainer') AND image_digest IS NOT NULL "
            "AND framework_version IS NOT NULL "
            "AND evidence_artifact_id IS NOT NULL AND started_at IS NOT NULL "
            "AND (subject_kind = 'fixture' OR scope_result = 'IN_SCOPE'))",
            name="ck_validation_run_outcome_needs_evidence",
        ),
        CheckConstraint(USAGE_MODES_SQL, name="ck_validation_run_usage_mode"),
        ForeignKeyConstraint(
            ["scope_decision_id", "scope_result"],
            ["scope_decision.id", "scope_decision.result"],
            name="fk_validation_run_scope",
        ),
        UniqueConstraint("id", "validated_finding_id", "result", name="uq_validation_run_result"),
        Index("ix_validation_run_finding", "finding_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("job.id"), nullable=False, unique=True)
    subject_kind: Mapped[str] = mapped_column(Text, nullable=False)
    fixture_id: Mapped[str | None] = mapped_column(Text)
    fixture_sha256: Mapped[bytes | None] = mapped_column(LargeBinary)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("finding.id"))
    validated_finding_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("finding.id"))
    snapshot_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("source_snapshot.id"))
    scope_decision_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    scope_result: Mapped[str | None] = mapped_column(Text)
    test_origin: Mapped[str] = mapped_column(Text, nullable=False)
    ai_output_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("ai_output.id"))
    statement: Mapped[str] = mapped_column(Text, nullable=False)  # what test_claim is meant to show
    preconditions: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False)
    project_artifact_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("artifact.id"), nullable=False)
    test_sha256: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    framework: Mapped[str] = mapped_column(Text, nullable=False)
    framework_version: Mapped[str | None] = mapped_column(Text)  # as reported by the tool, never assumed
    compiler_version: Mapped[str] = mapped_column(Text, nullable=False)  # the version the project demands
    image_digest: Mapped[str | None] = mapped_column(Text)
    isolation: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'none'"))
    argv: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    limits: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    environment: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'LOCAL_EPHEMERAL_CHAIN'"))
    network: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'none'"))
    broadcast: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    expected_result: Mapped[str | None] = mapped_column(Text)  # fixtures only
    result: Mapped[str | None] = mapped_column(Text)
    result_reason: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    evidence_artifact_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("artifact.id"))
    usage_mode: Mapped[str] = mapped_column(Text, nullable=False)
    requested_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# --- Disclosure reports (ADR-042) ----------------------------------------------------------------------------


class ReportDraft(Base):
    """A report about one finding for one programme. It stays on this machine: no code here can send it anywhere.

    Review and approval need a ``ready`` revision (trigger), and a ready revision needs a local reproduction.
    """

    __tablename__ = "report_draft"
    __table_args__ = (
        CheckConstraint(_in("status", REPORT_STATUSES), name="ck_report_draft_status"),
        CheckConstraint("(status = 'approved') = (approval_id IS NOT NULL)", name="ck_report_draft_approved_by_human"),
        CheckConstraint("revision >= 1", name="ck_report_draft_revision"),
        Index("uq_report_draft_open", "program_id", "finding_id", unique=True,
              postgresql_where=text("status <> 'withdrawn'")),
        Index("ix_report_draft_finding", "finding_id"),
    )  # fmt: skip

    id: Mapped[uuid.UUID] = _uuid_pk()
    program_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("bounty_program.id"), nullable=False)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("finding.id"), nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'draft'"))
    revision: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    approval_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("approval.id"))
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id"), nullable=False)
    created_at: Mapped[datetime] = _created()
    updated_at: Mapped[datetime] = _created()


class ReportRevision(Base):
    """Insert-only content of a report. The stored JSON document is the report; Markdown is rendered from it."""

    __tablename__ = "report_revision"
    __table_args__ = (
        UniqueConstraint("report_id", "revision", name="uq_report_revision"),
        CheckConstraint("scope_membership = 'in_scope'", name="ck_report_revision_in_scope"),
        CheckConstraint(
            "NOT ready OR (validation_run_id IS NOT NULL AND validation_result IS NOT NULL "
            "AND validation_result = 'REPRODUCED_LOCALLY' AND problems = '[]'::jsonb)",
            name="ck_report_revision_ready_needs_reproduction",
        ),
        ForeignKeyConstraint(
            ["scope_decision_id", "scope_membership"],
            ["scope_decision.id", "scope_decision.membership"],
            name="fk_report_revision_scope",
        ),
        ForeignKeyConstraint(
            ["validation_run_id", "finding_id", "validation_result"],
            ["validation_run.id", "validation_run.validated_finding_id", "validation_run.result"],
            name="fk_report_revision_validation",
        ),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    report_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("report_draft.id"), nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("finding.id"), nullable=False)
    finding_revision: Mapped[int] = mapped_column(Integer, nullable=False)
    policy_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("program_policy.id"), nullable=False)
    scope_decision_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    scope_membership: Mapped[str] = mapped_column(Text, nullable=False)
    validation_run_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    validation_result: Mapped[str | None] = mapped_column(Text)
    content: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)  # what the author wrote
    problems: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)  # what prevents a review
    ready: Mapped[bool] = mapped_column(Boolean, nullable=False)
    document_artifact_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("artifact.id"), nullable=False)
    document_sha256: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id"), nullable=False)
    created_at: Mapped[datetime] = _created()


class ReportExport(Base):
    """Insert-only: a file was produced for a person on this machine. An export is not a submission."""

    __tablename__ = "report_export"
    __table_args__ = (
        ForeignKeyConstraint(
            ["report_id", "revision"], ["report_revision.report_id", "report_revision.revision"],
            name="fk_report_export_revision",
        ),
        CheckConstraint(_in("format", REPORT_FORMATS), name="ck_report_export_format"),
        CheckConstraint(_in("report_status", REPORT_STATUSES), name="ck_report_export_status"),
    )  # fmt: skip

    id: Mapped[uuid.UUID] = _uuid_pk()
    report_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("report_draft.id"), nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    report_status: Mapped[str] = mapped_column(Text, nullable=False)  # at the time of the export, shown in the file
    format: Mapped[str] = mapped_column(Text, nullable=False)
    artifact_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("artifact.id"), nullable=False)
    sha256: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    exported_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("app_user.id"), nullable=False)
    exported_at: Mapped[datetime] = _created()


class ReportSubmission(Base):
    """A lead's permission for a person to hand an approved report to the programme, and that person's note of it.

    Sentinel does not submit. ``sent_at`` and ``external_reference`` are what a person says they did outside.
    """

    __tablename__ = "report_submission"
    __table_args__ = (
        ForeignKeyConstraint(
            ["report_id", "revision"], ["report_revision.report_id", "report_revision.revision"],
            name="fk_report_submission_revision",
        ),
        CheckConstraint(
            "expires_at > authorized_at AND expires_at <= authorized_at + interval '7 days'",
            name="ck_report_submission_expiry",
        ),
        CheckConstraint(
            "(sent_at IS NULL) = (sent_by IS NULL) AND (sent_at IS NULL) = (external_reference IS NULL) "
            "AND (sent_at IS NULL OR (sent_at >= authorized_at AND sent_at < expires_at))",
            name="ck_report_submission_sent",
        ),
        Index("uq_report_submission_revision", "report_id", "revision", unique=True,
              postgresql_where=text("sent_at IS NOT NULL")),
    )  # fmt: skip

    id: Mapped[uuid.UUID] = _uuid_pk()
    report_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("report_draft.id"), nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    channel: Mapped[str] = mapped_column(Text, nullable=False)  # the official channel the rules name
    approval_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("approval.id"), nullable=False)
    authorized_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    sent_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("app_user.id"))
    external_reference: Mapped[str | None] = mapped_column(Text)
