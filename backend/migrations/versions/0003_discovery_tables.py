"""Discovery tables: chain, protocol, contract, protocol_contract,
discovery_observation, indexer_cursor, campaign; provider_config circuit-breaker columns; FKs job.campaign_id ->
campaign and provider_config.chain_id -> chain.

`contract` and `protocol_contract` start with discovery columns only (a discovered candidate needs an address and an
association); migration 0005 adds the verification and snapshot columns.

Revision ID: 0003
Revises: 0002
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "protocol",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("canonical_slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("category", sa.Text(), nullable=True),
        sa.Column("website_url", sa.Text(), nullable=True),
        sa.Column("docs_url", sa.Text(), nullable=True),
        sa.Column("status", sa.Text(), server_default=sa.text("'candidate'"), nullable=False),
        sa.Column("merged_into_id", sa.UUID(), nullable=True),
        sa.Column("confidence", sa.Text(), server_default=sa.text("'LOW'"), nullable=False),
        sa.Column("confidence_score", sa.SmallInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "confidence_basis", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'"), nullable=False
        ),
        sa.Column("seed_tier", sa.SmallInteger(), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("confidence IN ('HIGH', 'MEDIUM', 'LOW', 'CONFLICT')", name="ck_protocol_confidence"),
        sa.CheckConstraint(
            "status IN ('candidate', 'active', 'inactive', 'unknown', 'merged')", name="ck_protocol_status"
        ),
        sa.CheckConstraint("confidence_score BETWEEN 0 AND 100", name="ck_protocol_confidence_score"),
        sa.ForeignKeyConstraint(
            ["merged_into_id"],
            ["protocol.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("canonical_slug"),
    )
    op.create_table(
        "chain",
        sa.Column("id", sa.Integer(), autoincrement=False, nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("short_name", sa.Text(), nullable=True),
        sa.Column("chain_label", sa.Text(), nullable=True),
        sa.Column("native_currency_name", sa.Text(), nullable=True),
        sa.Column("native_currency_symbol", sa.Text(), nullable=True),
        sa.Column("native_currency_decimals", sa.SmallInteger(), nullable=True),
        sa.Column("is_testnet", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("capabilities", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("extras", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("source_component_id", sa.Text(), nullable=False),
        sa.Column("source_revision", sa.Text(), nullable=False),
        sa.Column("metadata_synced_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_discovery_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("id > 0", name="ck_chain_id_positive"),
        sa.ForeignKeyConstraint(
            ["source_component_id"],
            ["compliance_component.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "campaign",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), server_default=sa.text("''"), nullable=False),
        sa.Column("status", sa.Text(), server_default=sa.text("'draft'"), nullable=False),
        sa.Column("usage_mode", sa.Text(), nullable=False),
        sa.Column("chains", postgresql.ARRAY(sa.Integer()), nullable=False),
        sa.Column("discovery_methods", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("provider_allowlist", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("sources", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column(
            "block_ranges", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'"), nullable=False
        ),
        sa.Column("budgets", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("cadence_minutes", sa.Integer(), nullable=False),
        sa.Column("policy_revision", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("approval_id", sa.UUID(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "status IN ('draft', 'pending_approval', 'active', 'paused', 'expired', 'retired')",
            name="ck_campaign_status",
        ),
        sa.CheckConstraint("usage_mode IN ('commercial', 'evaluation')", name="ck_campaign_usage_mode"),
        sa.CheckConstraint("cadence_minutes BETWEEN 5 AND 10080", name="ck_campaign_cadence"),
        sa.ForeignKeyConstraint(
            ["approval_id"],
            ["approval.id"],
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["app_user.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_campaign_due", "campaign", ["status", "next_run_at"], unique=False)
    op.create_table(
        "contract",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("chain_id", sa.Integer(), nullable=False),
        sa.Column("address", sa.LargeBinary(), nullable=False),
        sa.Column("kind", sa.Text(), server_default=sa.text("'unknown'"), nullable=False),
        sa.Column("code_hash", sa.LargeBinary(), nullable=True),
        sa.Column("code_checked_block", sa.BigInteger(), nullable=True),
        sa.Column("confidence", sa.Text(), server_default=sa.text("'LOW'"), nullable=False),
        sa.Column("confidence_score", sa.SmallInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "confidence_basis", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'"), nullable=False
        ),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("confidence IN ('HIGH', 'MEDIUM', 'LOW', 'CONFLICT')", name="ck_contract_confidence"),
        sa.CheckConstraint(
            "kind IN ('unknown', 'eoa', 'not_deployed', 'contract', 'proxy', 'implementation', 'beacon')",
            name="ck_contract_kind",
        ),
        sa.CheckConstraint("code_hash IS NULL OR octet_length(code_hash) = 32", name="ck_contract_code_hash_len"),
        sa.CheckConstraint("octet_length(address) = 20", name="ck_contract_address_len"),
        sa.ForeignKeyConstraint(
            ["chain_id"],
            ["chain.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("chain_id", "address", name="uq_contract_chain_address"),
    )
    op.create_table(
        "indexer_cursor",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("chain_id", sa.Integer(), nullable=False),
        sa.Column("provider_id", sa.Text(), nullable=False),
        sa.Column("watch_key", sa.Text(), nullable=False),
        sa.Column("last_block", sa.BigInteger(), nullable=False),
        sa.Column("last_block_hash", sa.LargeBinary(), nullable=True),
        sa.Column(
            "checkpoints", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'"), nullable=False
        ),
        sa.Column("mode", sa.Text(), server_default=sa.text("'finalized'"), nullable=False),
        sa.Column("status", sa.Text(), server_default=sa.text("'active'"), nullable=False),
        sa.Column("status_reason", sa.Text(), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("mode IN ('finalized', 'safe', 'depth')", name="ck_indexer_cursor_mode"),
        sa.CheckConstraint("status IN ('active', 'paused', 'error')", name="ck_indexer_cursor_status"),
        sa.CheckConstraint("last_block >= -1", name="ck_indexer_cursor_block"),
        sa.ForeignKeyConstraint(
            ["chain_id"],
            ["chain.id"],
        ),
        sa.ForeignKeyConstraint(
            ["provider_id"],
            ["provider_config.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("chain_id", "provider_id", "watch_key", name="uq_indexer_cursor"),
    )
    op.create_table(
        "protocol_contract",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("protocol_id", sa.UUID(), nullable=False),
        sa.Column("contract_id", sa.UUID(), nullable=False),
        sa.Column("role", sa.Text(), nullable=True),
        sa.Column("evidence_type", sa.Text(), nullable=False),
        sa.Column("confidence", sa.Text(), server_default=sa.text("'LOW'"), nullable=False),
        sa.Column("confidence_score", sa.SmallInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "confidence_basis", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'"), nullable=False
        ),
        sa.Column("review_status", sa.Text(), server_default=sa.text("'candidate'"), nullable=False),
        sa.Column("research_eligibility", sa.Text(), server_default=sa.text("'INSUFFICIENT_EVIDENCE'"), nullable=False),
        sa.Column("eligibility_reason", sa.Text(), server_default=sa.text("''"), nullable=False),
        sa.Column("reviewed_by", sa.UUID(), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "confidence IN ('HIGH', 'MEDIUM', 'LOW', 'CONFLICT')", name="ck_protocol_contract_confidence"
        ),
        sa.CheckConstraint(
            "evidence_type IN ('official_docs', 'official_registry', 'official_factory', 'seed', 'deployer_match', 'provider_listing', 'operator_assertion', 'event_heuristic', 'ai_suggestion', 'onchain_code')",
            name="ck_protocol_contract_evidence_type",
        ),
        sa.CheckConstraint(
            "research_eligibility IN ('ELIGIBLE', 'NEEDS_REVIEW', 'INSUFFICIENT_EVIDENCE', 'EVALUATION_ONLY', 'CHAIN_DISABLED', 'NOT_A_CONTRACT', 'EXCLUDED')",
            name="ck_protocol_contract_eligibility",
        ),
        sa.CheckConstraint(
            "review_status IN ('candidate', 'auto_accepted', 'confirmed', 'rejected', 'conflict')",
            name="ck_protocol_contract_review",
        ),
        sa.CheckConstraint("confidence_score BETWEEN 0 AND 100", name="ck_protocol_contract_score"),
        sa.ForeignKeyConstraint(
            ["contract_id"],
            ["contract.id"],
        ),
        sa.ForeignKeyConstraint(
            ["protocol_id"],
            ["protocol.id"],
        ),
        sa.ForeignKeyConstraint(
            ["reviewed_by"],
            ["app_user.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("protocol_id", "contract_id", name="uq_protocol_contract"),
    )
    op.create_index("ix_protocol_contract_contract", "protocol_contract", ["contract_id"], unique=False)
    op.create_index(
        "ix_protocol_contract_eligibility",
        "protocol_contract",
        ["research_eligibility", "confidence_score"],
        unique=False,
    )
    op.create_table(
        "discovery_observation",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("dedup_key", sa.LargeBinary(), nullable=False),
        sa.Column("method", sa.Text(), nullable=False),
        sa.Column("subject_type", sa.Text(), nullable=False),
        sa.Column("protocol_id", sa.UUID(), nullable=True),
        sa.Column("contract_id", sa.UUID(), nullable=True),
        sa.Column("chain_id", sa.Integer(), nullable=True),
        sa.Column("claim", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("evidence", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("evidence_type", sa.Text(), nullable=True),
        sa.Column("watch_key", sa.Text(), nullable=True),
        sa.Column("block_number", sa.BigInteger(), nullable=True),
        sa.Column("block_hash", sa.LargeBinary(), nullable=True),
        sa.Column("tx_hash", sa.LargeBinary(), nullable=True),
        sa.Column("log_index", sa.Integer(), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("source_component_id", sa.Text(), nullable=False),
        sa.Column("provider_id", sa.Text(), nullable=True),
        sa.Column("usage_mode", sa.Text(), nullable=False),
        sa.Column("raw_response_id", sa.UUID(), nullable=True),
        sa.Column("campaign_id", sa.UUID(), nullable=True),
        sa.Column("job_id", sa.UUID(), nullable=True),
        sa.CheckConstraint(
            "evidence_type IS NULL OR evidence_type IN ('official_docs', 'official_registry', 'official_factory', 'seed', 'deployer_match', 'provider_listing', 'operator_assertion', 'event_heuristic', 'ai_suggestion', 'onchain_code')",
            name="ck_observation_evidence_type",
        ),
        sa.CheckConstraint(
            "method IN ('seed', 'registry', 'factory', 'event_index', 'deployment', 'chain_metadata', 'provider_listing', 'operator_target', 'ai_suggestion', 'reorg_retraction')",
            name="ck_observation_method",
        ),
        sa.CheckConstraint(
            "subject_type IN ('protocol', 'contract', 'protocol_contract', 'protocol_chain', 'metric', 'deployer')",
            name="ck_observation_subject",
        ),
        sa.CheckConstraint("usage_mode IN ('commercial', 'evaluation')", name="ck_observation_usage_mode"),
        sa.CheckConstraint("octet_length(dedup_key) = 32", name="ck_observation_dedup_len"),
        sa.ForeignKeyConstraint(
            ["campaign_id"],
            ["campaign.id"],
        ),
        sa.ForeignKeyConstraint(
            ["chain_id"],
            ["chain.id"],
        ),
        sa.ForeignKeyConstraint(
            ["contract_id"],
            ["contract.id"],
        ),
        sa.ForeignKeyConstraint(
            ["job_id"],
            ["job.id"],
        ),
        sa.ForeignKeyConstraint(
            ["protocol_id"],
            ["protocol.id"],
        ),
        sa.ForeignKeyConstraint(
            ["provider_id"],
            ["provider_config.id"],
        ),
        sa.ForeignKeyConstraint(
            ["raw_response_id"],
            ["raw_response.id"],
        ),
        sa.ForeignKeyConstraint(
            ["source_component_id"],
            ["compliance_component.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("dedup_key"),
    )
    op.create_index("ix_observation_contract", "discovery_observation", ["contract_id", "observed_at"], unique=False)
    op.create_index("ix_observation_method", "discovery_observation", ["method", "observed_at"], unique=False)
    op.create_index("ix_observation_protocol", "discovery_observation", ["protocol_id", "observed_at"], unique=False)
    op.create_index(
        "ix_observation_watch", "discovery_observation", ["chain_id", "watch_key", "block_number"], unique=False
    )
    op.create_foreign_key("fk_job_campaign", "job", "campaign", ["campaign_id"], ["id"])
    op.add_column(
        "provider_config", sa.Column("consecutive_failures", sa.Integer(), server_default=sa.text("0"), nullable=False)
    )
    op.add_column("provider_config", sa.Column("circuit_open_until", sa.DateTime(timezone=True), nullable=True))
    op.create_foreign_key("fk_provider_config_chain", "provider_config", "chain", ["chain_id"], ["id"])
    op.add_column(
        "provider_config",
        sa.Column("options", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'"), nullable=False),
    )


def downgrade() -> None:
    op.drop_column("provider_config", "options")
    op.drop_constraint("fk_provider_config_chain", "provider_config", type_="foreignkey")
    op.drop_column("provider_config", "circuit_open_until")
    op.drop_column("provider_config", "consecutive_failures")
    op.drop_constraint("fk_job_campaign", "job", type_="foreignkey")
    op.drop_index("ix_observation_watch", table_name="discovery_observation")
    op.drop_index("ix_observation_protocol", table_name="discovery_observation")
    op.drop_index("ix_observation_method", table_name="discovery_observation")
    op.drop_index("ix_observation_contract", table_name="discovery_observation")
    op.drop_table("discovery_observation")
    op.drop_index("ix_protocol_contract_eligibility", table_name="protocol_contract")
    op.drop_index("ix_protocol_contract_contract", table_name="protocol_contract")
    op.drop_table("protocol_contract")
    op.drop_table("indexer_cursor")
    op.drop_table("contract")
    op.drop_index("ix_campaign_due", table_name="campaign")
    op.drop_table("campaign")
    op.drop_table("chain")
    op.drop_table("protocol")
