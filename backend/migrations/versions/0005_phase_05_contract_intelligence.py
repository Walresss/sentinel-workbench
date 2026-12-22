"""Contract intelligence: source_snapshot, source_file, contract_evidence,
contract_relation, source_acquisition; contract verification/proxy/readiness columns.

Generated with ``alembic revision --autogenerate`` against migration 0004 and completed by hand with the CHECK
constraints on the existing ``contract`` table (autogenerate does not detect those).

Revision ID: 0005
Revises: 0004
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CONTRACT_CHECKS = (
    (
        "ck_contract_verification_status",
        "verification_status IN ('VERIFIED_EXACT', 'VERIFIED_PARTIAL', 'MANUAL_SOURCE', 'UNVERIFIED', "
        "'PROVIDER_UNAVAILABLE', 'NOT_FOUND', 'BLOCKED_BY_POLICY', 'NOT_CHECKED')",
    ),
    (
        "ck_contract_verification_origin",
        "verification_origin IS NULL OR verification_origin IN ('provider_exact', 'provider_partial', "
        "'provider_verified', 'local_bytecode_exact', 'local_bytecode_partial', 'manual_attested')",
    ),
    ("ck_contract_proxy_status", "proxy_status IN ('not_checked', 'not_proxy', 'proxy', 'unknown_no_rpc')"),
    (
        "ck_contract_analysis_readiness",
        "analysis_readiness IN ('NOT_ASSESSED', 'READY', 'SOURCE_UNAVAILABLE', 'INCOMPLETE_METADATA', "
        "'NEEDS_REVIEW', 'NOT_A_CONTRACT', 'BLOCKED_BY_POLICY', 'STALE_SOURCE')",
    ),
    ("ck_contract_deployer_len", "deployer IS NULL OR octet_length(deployer) = 20"),
)


def upgrade() -> None:
    op.create_table(
        "contract_relation",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("from_contract_id", sa.UUID(), nullable=False),
        sa.Column("to_contract_id", sa.UUID(), nullable=False),
        sa.Column("relation", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("evidence_ids", postgresql.ARRAY(sa.UUID()), nullable=False),
        sa.Column("confidence", sa.Text(), nullable=False),
        sa.Column("valid_from_block", sa.BigInteger(), nullable=True),
        sa.Column("valid_to_block", sa.BigInteger(), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("confidence IN ('high', 'medium', 'low')", name="ck_contract_relation_confidence"),
        sa.CheckConstraint(
            "relation IN ('implementation', 'admin', 'beacon', 'minimal_proxy_target', 'created_by_factory', 'deployed_by', 'library_link')",
            name="ck_contract_relation_kind",
        ),
        sa.CheckConstraint("status IN ('current', 'historical', 'unknown_no_rpc')", name="ck_contract_relation_status"),
        sa.CheckConstraint("cardinality(evidence_ids) >= 1", name="ck_contract_relation_has_evidence"),
        sa.ForeignKeyConstraint(
            ["from_contract_id"],
            ["contract.id"],
        ),
        sa.ForeignKeyConstraint(
            ["to_contract_id"],
            ["contract.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "from_contract_id", "relation", "to_contract_id", "observed_at", name="uq_contract_relation_observed"
        ),
    )
    op.create_index("ix_contract_relation_from", "contract_relation", ["from_contract_id", "status"], unique=False)
    op.create_index("ix_contract_relation_to", "contract_relation", ["to_contract_id"], unique=False)
    op.create_table(
        "contract_evidence",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("contract_id", sa.UUID(), nullable=False),
        sa.Column("method", sa.Text(), nullable=False),
        sa.Column("evidence_class", sa.Text(), nullable=False),
        sa.Column("block_number", sa.BigInteger(), nullable=True),
        sa.Column("block_hash", sa.LargeBinary(), nullable=True),
        sa.Column("tx_hash", sa.LargeBinary(), nullable=True),
        sa.Column("log_index", sa.Integer(), nullable=True),
        sa.Column("raw_value", sa.LargeBinary(), nullable=True),
        sa.Column("decoded_address", sa.LargeBinary(), nullable=True),
        sa.Column("detail", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("source_component_id", sa.Text(), nullable=False),
        sa.Column("provider_id", sa.Text(), nullable=True),
        sa.Column("usage_mode", sa.Text(), nullable=False),
        sa.Column("job_id", sa.UUID(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "evidence_class IN ('third_party_metadata', 'onchain_observation', 'curated_reference', 'operator_assertion', 'sentinel_analysis', 'ai_suggestion')",
            name="ck_contract_evidence_class",
        ),
        sa.CheckConstraint(
            "method IN ('eip1967_impl_slot', 'eip1967_admin_slot', 'eip1967_beacon_slot', 'eip1822_slot', 'eip1167_bytecode', 'beacon_implementation_call', 'upgrade_event', 'admin_changed_event', 'beacon_upgraded_event', 'code_hash_observed', 'code_hash_change', 'creation_receipt', 'creation_trace', 'cbor_metadata', 'provider_metadata', 'source_change', 'relation_change')",
            name="ck_contract_evidence_method",
        ),
        sa.CheckConstraint(
            "usage_mode IN ('personal_non_commercial_research', 'commercial', 'evaluation')",
            name="ck_contract_evidence_usage_mode",
        ),
        sa.CheckConstraint(
            "decoded_address IS NULL OR octet_length(decoded_address) = 20", name="ck_contract_evidence_address_len"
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
            ["provider_id"],
            ["provider_config.id"],
        ),
        sa.ForeignKeyConstraint(
            ["source_component_id"],
            ["compliance_component.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_contract_evidence_contract", "contract_evidence", ["contract_id", "created_at"], unique=False)
    op.create_table(
        "source_snapshot",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("contract_id", sa.UUID(), nullable=False),
        sa.Column("match_type", sa.Text(), nullable=False),
        sa.Column("verification_origin", sa.Text(), nullable=False),
        sa.Column("language", sa.Text(), nullable=False),
        sa.Column("compiler_version", sa.Text(), nullable=True),
        sa.Column(
            "compiler_settings", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'"), nullable=False
        ),
        sa.Column("contract_name", sa.Text(), nullable=True),
        sa.Column("fully_qualified_name", sa.Text(), nullable=True),
        sa.Column("abi_artifact_id", sa.UUID(), nullable=True),
        sa.Column("abi_entry_count", sa.Integer(), nullable=True),
        sa.Column("bundle_sha256", sa.LargeBinary(), nullable=False),
        sa.Column("file_count", sa.Integer(), nullable=False),
        sa.Column("total_bytes", sa.BigInteger(), nullable=False),
        sa.Column(
            "dependency_graph", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'"), nullable=False
        ),
        sa.Column("declared_licenses", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("diff_artifact_id", sa.UUID(), nullable=True),
        sa.Column("supersedes_snapshot_id", sa.UUID(), nullable=True),
        sa.Column("source_component_id", sa.Text(), nullable=False),
        sa.Column("provider_id", sa.Text(), nullable=True),
        sa.Column("usage_mode", sa.Text(), nullable=False),
        sa.Column("retrieval_url", sa.Text(), nullable=True),
        sa.Column("attestation", sa.Text(), nullable=True),
        sa.Column("uploaded_by", sa.UUID(), nullable=True),
        sa.Column("job_id", sa.UUID(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("language IN ('solidity', 'vyper', 'other')", name="ck_snapshot_language"),
        sa.CheckConstraint(
            "match_type IN ('exact', 'partial', 'manual_upload', 'local_exact', 'local_partial')",
            name="ck_snapshot_match_type",
        ),
        sa.CheckConstraint(
            "usage_mode IN ('personal_non_commercial_research', 'commercial', 'evaluation')",
            name="ck_snapshot_usage_mode",
        ),
        sa.CheckConstraint(
            "verification_origin IN ('provider_exact', 'provider_partial', 'provider_verified', 'local_bytecode_exact', 'local_bytecode_partial', 'manual_attested')",
            name="ck_snapshot_verification_origin",
        ),
        sa.CheckConstraint("octet_length(bundle_sha256) = 32", name="ck_snapshot_bundle_len"),
        sa.ForeignKeyConstraint(
            ["abi_artifact_id"],
            ["artifact.id"],
        ),
        sa.ForeignKeyConstraint(
            ["contract_id"],
            ["contract.id"],
        ),
        sa.ForeignKeyConstraint(
            ["diff_artifact_id"],
            ["artifact.id"],
        ),
        sa.ForeignKeyConstraint(
            ["job_id"],
            ["job.id"],
        ),
        sa.ForeignKeyConstraint(
            ["provider_id"],
            ["provider_config.id"],
        ),
        sa.ForeignKeyConstraint(
            ["source_component_id"],
            ["compliance_component.id"],
        ),
        sa.ForeignKeyConstraint(
            ["supersedes_snapshot_id"],
            ["source_snapshot.id"],
        ),
        sa.ForeignKeyConstraint(
            ["uploaded_by"],
            ["app_user.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("contract_id", "bundle_sha256", name="uq_source_snapshot_bundle"),
    )
    op.create_index("ix_source_snapshot_contract", "source_snapshot", ["contract_id", "created_at"], unique=False)
    op.create_table(
        "source_acquisition",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("contract_id", sa.UUID(), nullable=False),
        sa.Column("outcome", sa.Text(), nullable=False),
        sa.Column("snapshot_id", sa.UUID(), nullable=True),
        sa.Column("attempts", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'"), nullable=False),
        sa.Column(
            "blocked_providers", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'"), nullable=False
        ),
        sa.Column("requested_by", sa.UUID(), nullable=True),
        sa.Column("job_id", sa.UUID(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "outcome IN ('ACQUIRED', 'DUPLICATE', 'UNVERIFIED', 'NOT_FOUND', 'PROVIDER_UNAVAILABLE', 'BLOCKED_BY_POLICY')",
            name="ck_source_acquisition_outcome",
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
            ["requested_by"],
            ["app_user.id"],
        ),
        sa.ForeignKeyConstraint(
            ["snapshot_id"],
            ["source_snapshot.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_source_acquisition_contract", "source_acquisition", ["contract_id", "started_at"], unique=False)
    op.create_table(
        "source_file",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("snapshot_id", sa.UUID(), nullable=False),
        sa.Column("path", sa.Text(), nullable=False),
        sa.Column("artifact_id", sa.UUID(), nullable=False),
        sa.Column("sha256", sa.LargeBinary(), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("spdx_license_id", sa.Text(), nullable=True),
        sa.CheckConstraint("octet_length(sha256) = 32", name="ck_source_file_sha256_len"),
        sa.ForeignKeyConstraint(
            ["artifact_id"],
            ["artifact.id"],
        ),
        sa.ForeignKeyConstraint(
            ["snapshot_id"],
            ["source_snapshot.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("snapshot_id", "path", name="uq_source_file_path"),
    )
    op.add_column(
        "contract", sa.Column("verification_status", sa.Text(), server_default=sa.text("'NOT_CHECKED'"), nullable=False)
    )
    op.add_column("contract", sa.Column("verification_origin", sa.Text(), nullable=True))
    op.add_column("contract", sa.Column("latest_snapshot_id", sa.UUID(), nullable=True))
    op.add_column("contract", sa.Column("metadata_hash", sa.LargeBinary(), nullable=True))
    op.add_column("contract", sa.Column("compiler_hint", sa.Text(), nullable=True))
    op.add_column("contract", sa.Column("deployer", sa.LargeBinary(), nullable=True))
    op.add_column("contract", sa.Column("creation_tx", sa.LargeBinary(), nullable=True))
    op.add_column("contract", sa.Column("creation_block", sa.BigInteger(), nullable=True))
    op.add_column(
        "contract", sa.Column("proxy_status", sa.Text(), server_default=sa.text("'not_checked'"), nullable=False)
    )
    op.add_column(
        "contract", sa.Column("monitor_priority", sa.SmallInteger(), server_default=sa.text("100"), nullable=False)
    )
    op.add_column("contract", sa.Column("next_change_check_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "contract", sa.Column("analysis_readiness", sa.Text(), server_default=sa.text("'NOT_ASSESSED'"), nullable=False)
    )
    op.add_column("contract", sa.Column("readiness_reason", sa.Text(), server_default=sa.text("''"), nullable=False))
    op.create_index(
        "ix_contract_change_check",
        "contract",
        ["next_change_check_at"],
        unique=False,
        postgresql_where=sa.text("next_change_check_at IS NOT NULL"),
    )
    op.create_foreign_key(
        "fk_contract_latest_snapshot", "contract", "source_snapshot", ["latest_snapshot_id"], ["id"], use_alter=True
    )
    for name, condition in _CONTRACT_CHECKS:
        op.create_check_constraint(name, "contract", condition)


def downgrade() -> None:
    for name, _ in _CONTRACT_CHECKS:
        op.drop_constraint(name, "contract", type_="check")
    op.drop_constraint("fk_contract_latest_snapshot", "contract", type_="foreignkey")
    op.drop_index(
        "ix_contract_change_check", table_name="contract", postgresql_where=sa.text("next_change_check_at IS NOT NULL")
    )
    op.drop_column("contract", "readiness_reason")
    op.drop_column("contract", "analysis_readiness")
    op.drop_column("contract", "next_change_check_at")
    op.drop_column("contract", "monitor_priority")
    op.drop_column("contract", "proxy_status")
    op.drop_column("contract", "creation_block")
    op.drop_column("contract", "creation_tx")
    op.drop_column("contract", "deployer")
    op.drop_column("contract", "compiler_hint")
    op.drop_column("contract", "metadata_hash")
    op.drop_column("contract", "latest_snapshot_id")
    op.drop_column("contract", "verification_origin")
    op.drop_column("contract", "verification_status")
    op.drop_table("source_file")
    op.drop_index("ix_source_acquisition_contract", table_name="source_acquisition")
    op.drop_table("source_acquisition")
    op.drop_index("ix_source_snapshot_contract", table_name="source_snapshot")
    op.drop_table("source_snapshot")
    op.drop_index("ix_contract_evidence_contract", table_name="contract_evidence")
    op.drop_table("contract_evidence")
    op.drop_index("ix_contract_relation_to", table_name="contract_relation")
    op.drop_index("ix_contract_relation_from", table_name="contract_relation")
    op.drop_table("contract_relation")
