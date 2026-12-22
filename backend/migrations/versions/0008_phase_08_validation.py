"""Scope records, scope decisions and validation runs.

Generated with ``alembic revision --autogenerate`` against migration 0007 and reviewed. Hand-written: the changed
checks of ``approval`` and ``finding`` and the triggers that keep decisions and finished runs unchangeable.

Revision ID: 0008
Revises: 0007
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_OLD_SUBJECTS = (
    "campaign",
    "scope_decision",
    "validation_request",
    "finding_confirmation",
    "report",
    "ai_output",
    "protocol_contract",
    "merge_proposal",
)
_FUNCTIONS = {
    # insert-only: the answer of the gate at one moment
    "scope_decision": "RAISE EXCEPTION 'scope_decision is insert-only (% rejected)', TG_OP USING ERRCODE = 'insufficient_privilege';",
    # what was read in the rules never changes; only the decision about the record does, and an end is final
    "scope_record": """
        IF TG_OP = 'DELETE' OR OLD.status IN ('rejected', 'withdrawn') OR
           (to_jsonb(OLD) - ARRAY['status', 'approval_id', 'withdrawn_by', 'withdrawn_reason'])
           IS DISTINCT FROM
           (to_jsonb(NEW) - ARRAY['status', 'approval_id', 'withdrawn_by', 'withdrawn_reason']) THEN
            RAISE EXCEPTION 'scope_record content cannot be changed (% rejected)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;""",
    # a finished run is evidence
    "validation_run": """
        IF TG_OP = 'DELETE' OR OLD.result IS NOT NULL THEN
            RAISE EXCEPTION 'a finished validation_run cannot be changed (% rejected)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;""",
}


def _subjects(values: tuple[str, ...]) -> str:
    return f"subject_type IN ({', '.join(repr(v) for v in values)})"


def upgrade() -> None:
    op.create_table(
        "scope_decision",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("contract_id", sa.UUID(), nullable=False),
        sa.Column("stage", sa.Text(), nullable=False),
        sa.Column("result", sa.Text(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("record_ids", postgresql.ARRAY(sa.UUID()), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("result <> 'IN_SCOPE' OR cardinality(record_ids) > 0", name="ck_scope_decision_has_basis"),
        sa.CheckConstraint(
            "result IN ('IN_SCOPE', 'OUT_OF_SCOPE', 'NOT_PERMITTED', 'AMBIGUOUS', 'STALE', 'UNKNOWN')",
            name="ck_scope_decision_result",
        ),
        sa.CheckConstraint("stage IN ('request', 'execution')", name="ck_scope_decision_stage"),
        sa.ForeignKeyConstraint(
            ["contract_id"],
            ["contract.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("id", "result", name="uq_scope_decision_result"),
    )
    op.create_index("ix_scope_decision_contract", "scope_decision", ["contract_id", "decided_at"], unique=False)
    op.create_table(
        "scope_record",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("contract_id", sa.UUID(), nullable=False),
        sa.Column("program_name", sa.Text(), nullable=False),
        sa.Column("policy_url", sa.Text(), nullable=False),
        sa.Column("policy_excerpt", sa.Text(), nullable=False),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("verdict", sa.Text(), nullable=False),
        sa.Column("local_testing", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), server_default=sa.text("'pending'"), nullable=False),
        sa.Column("approval_id", sa.UUID(), nullable=True),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("withdrawn_by", sa.UUID(), nullable=True),
        sa.Column("withdrawn_reason", sa.Text(), nullable=True),
        sa.CheckConstraint("(status = 'withdrawn') = (withdrawn_by IS NOT NULL)", name="ck_scope_record_withdrawn"),
        sa.CheckConstraint("local_testing IN ('permitted', 'forbidden', 'not_stated')", name="ck_scope_record_testing"),
        sa.CheckConstraint("status IN ('pending', 'approved', 'rejected', 'withdrawn')", name="ck_scope_record_status"),
        sa.CheckConstraint(
            "status NOT IN ('approved', 'rejected') OR approval_id IS NOT NULL", name="ck_scope_record_decided_by_human"
        ),
        sa.CheckConstraint(
            "valid_until > captured_at AND valid_until <= captured_at + interval '90 days'",
            name="ck_scope_record_validity",
        ),
        sa.CheckConstraint("verdict IN ('in_scope', 'out_of_scope')", name="ck_scope_record_verdict"),
        sa.ForeignKeyConstraint(
            ["approval_id"],
            ["approval.id"],
        ),
        sa.ForeignKeyConstraint(
            ["contract_id"],
            ["contract.id"],
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["app_user.id"],
        ),
        sa.ForeignKeyConstraint(
            ["withdrawn_by"],
            ["app_user.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scope_record_contract", "scope_record", ["contract_id", "status"], unique=False)
    op.create_table(
        "validation_run",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("job_id", sa.UUID(), nullable=False),
        sa.Column("subject_kind", sa.Text(), nullable=False),
        sa.Column("fixture_id", sa.Text(), nullable=True),
        sa.Column("fixture_sha256", sa.LargeBinary(), nullable=True),
        sa.Column("finding_id", sa.UUID(), nullable=True),
        sa.Column("validated_finding_id", sa.UUID(), nullable=True),
        sa.Column("snapshot_id", sa.UUID(), nullable=True),
        sa.Column("scope_decision_id", sa.UUID(), nullable=True),
        sa.Column("scope_result", sa.Text(), nullable=True),
        sa.Column("test_origin", sa.Text(), nullable=False),
        sa.Column("ai_output_id", sa.UUID(), nullable=True),
        sa.Column("statement", sa.Text(), nullable=False),
        sa.Column("preconditions", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("project_artifact_id", sa.UUID(), nullable=False),
        sa.Column("test_sha256", sa.LargeBinary(), nullable=False),
        sa.Column("framework", sa.Text(), nullable=False),
        sa.Column("framework_version", sa.Text(), nullable=True),
        sa.Column("compiler_version", sa.Text(), nullable=False),
        sa.Column("image_digest", sa.Text(), nullable=True),
        sa.Column("isolation", sa.Text(), server_default=sa.text("'none'"), nullable=False),
        sa.Column("argv", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("limits", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("environment", sa.Text(), server_default=sa.text("'LOCAL_EPHEMERAL_CHAIN'"), nullable=False),
        sa.Column("network", sa.Text(), server_default=sa.text("'none'"), nullable=False),
        sa.Column("broadcast", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("expected_result", sa.Text(), nullable=True),
        sa.Column("result", sa.Text(), nullable=True),
        sa.Column("result_reason", sa.Text(), server_default=sa.text("''"), nullable=False),
        sa.Column("evidence_artifact_id", sa.UUID(), nullable=True),
        sa.Column("usage_mode", sa.Text(), nullable=False),
        sa.Column("requested_by", sa.UUID(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(subject_kind = 'fixture' AND fixture_id IS NOT NULL AND fixture_sha256 IS NOT NULL AND octet_length(fixture_sha256) = 32 AND snapshot_id IS NULL AND validated_finding_id IS NULL AND scope_decision_id IS NULL AND test_origin = 'fixture') OR (subject_kind = 'target' AND fixture_id IS NULL AND fixture_sha256 IS NULL AND snapshot_id IS NOT NULL AND finding_id IS NOT NULL AND validated_finding_id IS NOT DISTINCT FROM finding_id AND scope_decision_id IS NOT NULL AND scope_result IS NOT NULL AND test_origin <> 'fixture')",
            name="ck_validation_run_subject",
        ),
        sa.CheckConstraint("(test_origin = 'ai_proposal') = (ai_output_id IS NOT NULL)", name="ck_validation_run_ai"),
        sa.CheckConstraint("environment = 'LOCAL_EPHEMERAL_CHAIN'", name="ck_validation_run_environment"),
        sa.CheckConstraint("isolation IN ('none', 'container')", name="ck_validation_run_isolation"),
        sa.CheckConstraint("network = 'none' AND broadcast = false", name="ck_validation_run_never_live"),
        sa.CheckConstraint(
            "result IS NULL OR result IN ('REPRODUCED_LOCALLY', 'NOT_REPRODUCED', 'INCONCLUSIVE', 'ERROR', 'TIMED_OUT', 'CANCELLED', 'BLOCKED')",
            name="ck_validation_run_result",
        ),
        sa.CheckConstraint(
            "result IS NULL OR result NOT IN ('REPRODUCED_LOCALLY', 'NOT_REPRODUCED', 'INCONCLUSIVE') OR (isolation = 'container' AND image_digest IS NOT NULL AND framework_version IS NOT NULL AND evidence_artifact_id IS NOT NULL AND started_at IS NOT NULL AND (subject_kind = 'fixture' OR scope_result = 'IN_SCOPE'))",
            name="ck_validation_run_outcome_needs_evidence",
        ),
        sa.CheckConstraint(
            "test_origin IN ('fixture', 'analyst', 'ai_proposal')", name="ck_validation_run_test_origin"
        ),
        sa.CheckConstraint(
            "usage_mode IN ('personal_non_commercial_research', 'commercial', 'evaluation')",
            name="ck_validation_run_usage_mode",
        ),
        sa.CheckConstraint("(result IS NULL) = (finished_at IS NULL)", name="ck_validation_run_finished"),
        sa.ForeignKeyConstraint(
            ["ai_output_id"],
            ["ai_output.id"],
        ),
        sa.ForeignKeyConstraint(
            ["evidence_artifact_id"],
            ["artifact.id"],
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
            ["project_artifact_id"],
            ["artifact.id"],
        ),
        sa.ForeignKeyConstraint(
            ["requested_by"],
            ["app_user.id"],
        ),
        sa.ForeignKeyConstraint(
            ["scope_decision_id", "scope_result"],
            ["scope_decision.id", "scope_decision.result"],
            name="fk_validation_run_scope",
        ),
        sa.ForeignKeyConstraint(
            ["snapshot_id"],
            ["source_snapshot.id"],
        ),
        sa.ForeignKeyConstraint(
            ["validated_finding_id"],
            ["finding.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("id", "validated_finding_id", "result", name="uq_validation_run_result"),
        sa.UniqueConstraint("job_id"),
    )
    op.create_index("ix_validation_run_finding", "validation_run", ["finding_id", "created_at"], unique=False)
    op.add_column("finding", sa.Column("validation_run_id", sa.UUID(), nullable=True))
    op.create_foreign_key(
        "fk_finding_validation_result",
        "finding",
        "validation_run",
        ["validation_run_id", "id", "validation_state"],
        ["id", "validated_finding_id", "result"],
        use_alter=True,
    )

    op.create_check_constraint(
        "ck_finding_validation_has_run",
        "finding",
        "(validation_state IN ('REPRODUCED_LOCALLY', 'NOT_REPRODUCED', 'INCONCLUSIVE')) = (validation_run_id IS NOT NULL)",
    )
    op.drop_constraint("ck_approval_subject_type", "approval", type_="check")
    op.create_check_constraint("ck_approval_subject_type", "approval", _subjects((*_OLD_SUBJECTS, "scope_record")))
    for table, body in _FUNCTIONS.items():
        op.execute(f"CREATE FUNCTION {table}_guard() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN {body} END; $$")
        op.execute(
            f"CREATE TRIGGER {table}_guard BEFORE UPDATE OR DELETE ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION {table}_guard()"
        )
        op.execute(
            f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION finding_history_reject_change()"
        )


def downgrade() -> None:
    op.execute("DELETE FROM approval WHERE subject_type = 'scope_record'")
    op.drop_constraint("ck_approval_subject_type", "approval", type_="check")
    op.create_check_constraint("ck_approval_subject_type", "approval", _subjects(_OLD_SUBJECTS))
    op.drop_constraint("ck_finding_validation_has_run", "finding", type_="check")
    op.drop_constraint("fk_finding_validation_result", "finding", type_="foreignkey")
    op.drop_column("finding", "validation_run_id")
    op.drop_index("ix_validation_run_finding", table_name="validation_run")
    op.drop_table("validation_run")
    op.drop_index("ix_scope_record_contract", table_name="scope_record")
    op.drop_table("scope_record")
    op.drop_index("ix_scope_decision_contract", table_name="scope_decision")
    op.drop_table("scope_decision")
    for table in _FUNCTIONS:
        op.execute(f"DROP FUNCTION {table}_guard()")
