"""Findings, triage history and AI proposals.

Generated with ``alembic revision --autogenerate`` against migration 0006 and reviewed. The triggers that make
``finding_source`` and ``finding_change`` insert-only are hand-written.

Revision ID: 0007
Revises: 0006
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_INSERT_ONLY = ("finding_source", "finding_change")


def upgrade() -> None:
    op.create_table(
        "finding",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("contract_id", sa.UUID(), nullable=False),
        sa.Column("snapshot_id", sa.UUID(), nullable=False),
        sa.Column("predecessor_id", sa.UUID(), nullable=True),
        sa.Column("dedup_key", sa.LargeBinary(), nullable=False),
        sa.Column("code_key", sa.LargeBinary(), nullable=False),
        sa.Column("origin", sa.Text(), nullable=False),
        sa.Column("created_by", sa.UUID(), nullable=True),
        sa.Column("rule_id", sa.Text(), nullable=False),
        sa.Column("category", sa.Text(), nullable=False),
        sa.Column("taxonomy_refs", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("path", sa.Text(), nullable=True),
        sa.Column("line_start", sa.Integer(), nullable=True),
        sa.Column("line_end", sa.Integer(), nullable=True),
        sa.Column("contract_name", sa.Text(), nullable=True),
        sa.Column("function_name", sa.Text(), nullable=True),
        sa.Column("excerpt", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), server_default=sa.text("'new'"), nullable=False),
        sa.Column("resolution", sa.Text(), nullable=True),
        sa.Column("severity", sa.Text(), server_default=sa.text("'unrated'"), nullable=False),
        sa.Column("severity_basis", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("confidence", sa.Text(), server_default=sa.text("'unknown'"), nullable=False),
        sa.Column("confidence_by_analyst", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("exploitability", sa.Text(), server_default=sa.text("'not_assessed'"), nullable=False),
        sa.Column("validation_state", sa.Text(), server_default=sa.text("'NOT_VALIDATED'"), nullable=False),
        sa.Column("version_state", sa.Text(), nullable=True),
        sa.Column("next_version_state", sa.Text(), nullable=True),
        sa.Column("duplicate_of_id", sa.UUID(), nullable=True),
        sa.Column("priority", sa.SmallInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("priority_band", sa.Text(), server_default=sa.text("'low'"), nullable=False),
        sa.Column(
            "priority_reasons", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'"), nullable=False
        ),
        sa.Column("rules_revision", sa.Text(), nullable=False),
        sa.Column("revision", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("first_detected_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "(status = 'rejected') = (resolution IS NOT NULL)", name="ck_finding_rejected_has_resolution"
        ),
        sa.CheckConstraint("confidence IN ('high', 'medium', 'low', 'unknown')", name="ck_finding_confidence"),
        sa.CheckConstraint(
            "exploitability IN ('not_assessed', 'unlikely', 'conditional', 'plausible', 'demonstrated_in_test')",
            name="ck_finding_exploitability",
        ),
        sa.CheckConstraint(
            "next_version_state IS NULL OR next_version_state IN ('still_present', 'not_seen_in_new_version')",
            name="ck_finding_next_version_state",
        ),
        sa.CheckConstraint("origin = 'tool' OR created_by IS NOT NULL", name="ck_finding_author"),
        sa.CheckConstraint("origin IN ('tool', 'analyst')", name="ck_finding_origin"),
        sa.CheckConstraint("priority_band IN ('high', 'medium', 'low')", name="ck_finding_priority_band"),
        sa.CheckConstraint(
            "resolution IS NULL OR resolution IN ('false_positive', 'not_a_security_issue', 'intended_behaviour', 'accepted_risk', 'confirmed_duplicate')",
            name="ck_finding_resolution",
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'informational', 'unrated')", name="ck_finding_severity"
        ),
        sa.CheckConstraint(
            "status IN ('new', 'needs_review', 'likely_false_positive', 'needs_validation', 'validated_in_test', 'rejected', 'duplicate_candidate', 'report_ready')",
            name="ck_finding_status",
        ),
        sa.CheckConstraint(
            "validation_state = 'REPRODUCED_LOCALLY' OR (status NOT IN ('validated_in_test', 'report_ready') AND exploitability <> 'demonstrated_in_test')",
            name="ck_finding_validated_needs_reproduction",
        ),
        sa.CheckConstraint(
            "validation_state IN ('NOT_VALIDATED', 'REPRODUCED_LOCALLY', 'NOT_REPRODUCED', 'INCONCLUSIVE', 'BLOCKED_BY_SCOPE')",
            name="ck_finding_validation_state",
        ),
        sa.CheckConstraint(
            "version_state IS NULL OR version_state IN ('new_in_version', 'still_present')",
            name="ck_finding_version_state",
        ),
        sa.CheckConstraint("duplicate_of_id IS NULL OR duplicate_of_id <> id", name="ck_finding_not_its_own_duplicate"),
        sa.CheckConstraint("octet_length(dedup_key) = 32 AND octet_length(code_key) = 32", name="ck_finding_key_len"),
        sa.CheckConstraint("priority BETWEEN 0 AND 100", name="ck_finding_priority"),
        sa.ForeignKeyConstraint(
            ["contract_id"],
            ["contract.id"],
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["app_user.id"],
        ),
        sa.ForeignKeyConstraint(
            ["duplicate_of_id"],
            ["finding.id"],
        ),
        sa.ForeignKeyConstraint(
            ["predecessor_id"],
            ["finding.id"],
        ),
        sa.ForeignKeyConstraint(
            ["snapshot_id"],
            ["source_snapshot.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("snapshot_id", "dedup_key", name="uq_finding_snapshot_key"),
    )
    op.create_index("ix_finding_code_key", "finding", ["code_key"], unique=False)
    op.create_index("ix_finding_contract", "finding", ["contract_id", "status"], unique=False)
    op.create_index("ix_finding_dedup_key", "finding", ["dedup_key"], unique=False)
    op.create_index("ix_finding_duplicate_of", "finding", ["duplicate_of_id"], unique=False)
    op.create_index("ix_finding_queue", "finding", ["priority", "id"], unique=False)
    op.create_table(
        "ai_run",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("job_id", sa.UUID(), nullable=False),
        sa.Column("finding_id", sa.UUID(), nullable=False),
        sa.Column("task", sa.Text(), nullable=False),
        sa.Column("provider_id", sa.Text(), nullable=False),
        sa.Column("model_id", sa.Text(), nullable=True),
        sa.Column("prompt_version", sa.Text(), nullable=False),
        sa.Column("input_component_ids", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column(
            "flow_policy_decision",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("turns", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("input_tokens", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("output_tokens", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("status_reason", sa.Text(), server_default=sa.text("''"), nullable=False),
        sa.Column("transcript_artifact_id", sa.UUID(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('RUNNING', 'COMPLETED', 'REFUSED', 'BUDGET_EXHAUSTED', 'FAILED', 'NOT_CONFIGURED', 'BLOCKED_BY_POLICY')",
            name="ck_ai_run_status",
        ),
        sa.CheckConstraint(
            "task IN ('finding_review', 'pattern_review', 'correlation', 'test_proposal')", name="ck_ai_run_task"
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["finding.id"],
        ),
        sa.ForeignKeyConstraint(
            ["job_id"],
            ["job.id"],
        ),
        sa.ForeignKeyConstraint(
            ["transcript_artifact_id"],
            ["artifact.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_run_finding", "ai_run", ["finding_id", "started_at"], unique=False)
    op.create_table(
        "finding_annotation",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("finding_id", sa.UUID(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column(
            "evidence_refs", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'"), nullable=False
        ),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("resolved_by", sa.UUID(), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolution_note", sa.Text(), nullable=True),
        sa.CheckConstraint(
            "(resolved_at IS NULL) = (resolved_by IS NULL) AND (resolved_at IS NULL OR kind = 'EVIDENCE_GAP')",
            name="ck_finding_annotation_resolution",
        ),
        sa.CheckConstraint("kind IN ('ANALYST_NOTE', 'EVIDENCE_GAP')", name="ck_finding_annotation_kind"),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["app_user.id"],
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["finding.id"],
        ),
        sa.ForeignKeyConstraint(
            ["resolved_by"],
            ["app_user.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_finding_annotation_finding", "finding_annotation", ["finding_id", "id"], unique=False)
    op.create_table(
        "known_issue_match",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("finding_id", sa.UUID(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("source_name", sa.Text(), nullable=False),
        sa.Column("source_url", sa.Text(), nullable=False),
        sa.Column("published_on", sa.Date(), nullable=False),
        sa.Column("match_basis", sa.Text(), nullable=False),
        sa.Column("review_status", sa.Text(), server_default=sa.text("'candidate'"), nullable=False),
        sa.Column("review_reason", sa.Text(), nullable=True),
        sa.Column("reviewed_by", sa.UUID(), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "(review_status = 'candidate') = (reviewed_by IS NULL)", name="ck_known_issue_reviewed_by_human"
        ),
        sa.CheckConstraint("review_status IN ('candidate', 'confirmed', 'dismissed')", name="ck_known_issue_review"),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["app_user.id"],
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["finding.id"],
        ),
        sa.ForeignKeyConstraint(
            ["reviewed_by"],
            ["app_user.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("finding_id", "source_url", name="uq_known_issue_match"),
    )
    op.create_table(
        "ai_output",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("ai_run_id", sa.UUID(), nullable=False),
        sa.Column("finding_id", sa.UUID(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("verifier_status", sa.Text(), nullable=False),
        sa.Column(
            "verifier_problems", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'"), nullable=False
        ),
        sa.Column("review_status", sa.Text(), server_default=sa.text("'proposed'"), nullable=False),
        sa.Column("reviewed_by", sa.UUID(), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "(review_status = 'proposed') = (reviewed_by IS NULL)", name="ck_ai_output_reviewed_by_human"
        ),
        sa.CheckConstraint(
            "kind IN ('TRIAGE_ASSESSMENT', 'HYPOTHESIS', 'CORRELATION', 'TEST_PROPOSAL')", name="ck_ai_output_kind"
        ),
        sa.CheckConstraint(
            "review_status <> 'accepted' OR verifier_status = 'PASSED'", name="ck_ai_output_accept_needs_verifier"
        ),
        sa.CheckConstraint("review_status IN ('proposed', 'accepted', 'rejected')", name="ck_ai_output_review"),
        sa.CheckConstraint("verifier_status IN ('PASSED', 'REJECTED_BY_VERIFIER')", name="ck_ai_output_verifier"),
        sa.ForeignKeyConstraint(
            ["ai_run_id"],
            ["ai_run.id"],
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["finding.id"],
        ),
        sa.ForeignKeyConstraint(
            ["reviewed_by"],
            ["app_user.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_output_finding", "ai_output", ["finding_id", "id"], unique=False)
    op.create_table(
        "finding_source",
        sa.Column("tool_finding_id", sa.UUID(), nullable=False),
        sa.Column("finding_id", sa.UUID(), nullable=False),
        sa.Column("linked_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["finding.id"],
        ),
        sa.ForeignKeyConstraint(
            ["tool_finding_id"],
            ["tool_finding.id"],
        ),
        sa.PrimaryKeyConstraint("tool_finding_id"),
    )
    op.create_index("ix_finding_source_finding", "finding_source", ["finding_id"], unique=False)
    op.create_table(
        "finding_change",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("finding_id", sa.UUID(), nullable=False),
        sa.Column("field", sa.Text(), nullable=False),
        sa.Column("from_value", sa.Text(), nullable=True),
        sa.Column("to_value", sa.Text(), nullable=True),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("detail", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column(
            "evidence_refs", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'"), nullable=False
        ),
        sa.Column("ai_output_id", sa.UUID(), nullable=True),
        sa.Column("approval_id", sa.UUID(), nullable=True),
        sa.Column("changed_by", sa.UUID(), nullable=False),
        sa.Column("changed_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "field IN ('status', 'severity', 'confidence', 'exploitability', 'validation_state')",
            name="ck_finding_change_field",
        ),
        sa.CheckConstraint("length(btrim(reason)) > 0", name="ck_finding_change_reason"),
        sa.ForeignKeyConstraint(
            ["ai_output_id"],
            ["ai_output.id"],
        ),
        sa.ForeignKeyConstraint(
            ["approval_id"],
            ["approval.id"],
        ),
        sa.ForeignKeyConstraint(
            ["changed_by"],
            ["app_user.id"],
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["finding.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_finding_change_finding", "finding_change", ["finding_id", "id"], unique=False)
    op.create_table(
        "finding_link",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("finding_a_id", sa.UUID(), nullable=False),
        sa.Column("finding_b_id", sa.UUID(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("ai_output_id", sa.UUID(), nullable=True),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("kind IN ('same_root_cause', 'related')", name="ck_finding_link_kind"),
        sa.CheckConstraint("finding_a_id < finding_b_id", name="ck_finding_link_order"),
        sa.ForeignKeyConstraint(
            ["ai_output_id"],
            ["ai_output.id"],
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["app_user.id"],
        ),
        sa.ForeignKeyConstraint(
            ["finding_a_id"],
            ["finding.id"],
        ),
        sa.ForeignKeyConstraint(
            ["finding_b_id"],
            ["finding.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("finding_a_id", "finding_b_id", "kind", name="uq_finding_link"),
    )
    op.create_index("ix_finding_link_b", "finding_link", ["finding_b_id"], unique=False)
    op.execute(
        """
        CREATE FUNCTION finding_history_reject_change() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION '% is insert-only (% rejected)', TG_TABLE_NAME, TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END;
        $$;
        """
    )
    for table in _INSERT_ONLY:
        op.execute(
            f"CREATE TRIGGER {table}_insert_only BEFORE UPDATE OR DELETE OR TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION finding_history_reject_change()"
        )


def downgrade() -> None:
    for table in _INSERT_ONLY:
        op.execute(f"DROP TRIGGER IF EXISTS {table}_insert_only ON {table}")
    op.execute("DROP FUNCTION IF EXISTS finding_history_reject_change()")
    op.drop_index("ix_finding_link_b", table_name="finding_link")
    op.drop_table("finding_link")
    op.drop_index("ix_finding_change_finding", table_name="finding_change")
    op.drop_table("finding_change")
    op.drop_index("ix_finding_source_finding", table_name="finding_source")
    op.drop_table("finding_source")
    op.drop_index("ix_ai_output_finding", table_name="ai_output")
    op.drop_table("ai_output")
    op.drop_table("known_issue_match")
    op.drop_index("ix_finding_annotation_finding", table_name="finding_annotation")
    op.drop_table("finding_annotation")
    op.drop_index("ix_ai_run_finding", table_name="ai_run")
    op.drop_table("ai_run")
    op.drop_index("ix_finding_queue", table_name="finding")
    op.drop_index("ix_finding_duplicate_of", table_name="finding")
    op.drop_index("ix_finding_dedup_key", table_name="finding")
    op.drop_index("ix_finding_contract", table_name="finding")
    op.drop_index("ix_finding_code_key", table_name="finding")
    op.drop_table("finding")
