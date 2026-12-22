"""Disclosure programmes, versions of their rules, and report drafts (ADR-042).

Generated with ``alembic revision --autogenerate`` against migration 0008 and reviewed. Hand-written: the changed
checks, the refusal to drop existing scope records, and the triggers.

``program_policy`` replaces ``scope_record``: rules belong to a programme and its versions, not to one contract.

Revision ID: 0009
Revises: 0008
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_KEPT_SUBJECTS = (
    "campaign",
    "scope_decision",
    "validation_request",
    "finding_confirmation",
    "report",
    "ai_output",
    "protocol_contract",
    "merge_proposal",
)
_INSERT_ONLY = ("bounty_program", "program_asset", "policy_check", "report_revision", "report_export")
_FUNCTIONS = {
    # what was read never changes; only the decision about the version does, and an end is final
    "program_policy": (
        "UPDATE OR DELETE",
        """
        IF TG_OP = 'DELETE' OR OLD.status IN ('rejected', 'withdrawn') OR
           (to_jsonb(OLD) - ARRAY['status', 'approval_id', 'withdrawn_by', 'withdrawn_reason'])
           IS DISTINCT FROM
           (to_jsonb(NEW) - ARRAY['status', 'approval_id', 'withdrawn_by', 'withdrawn_reason']) THEN
            RAISE EXCEPTION 'program_policy content cannot be changed (% rejected)', TG_OP USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;""",
    ),
    # no review without a revision that rests on a local reproduction of this finding
    "report_draft": (
        "INSERT OR UPDATE OR DELETE",
        """
        IF TG_OP = 'DELETE' THEN
            RAISE EXCEPTION 'reports are withdrawn, never deleted (% rejected)', TG_OP USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF TG_OP = 'UPDATE' AND (OLD.status = 'withdrawn' OR NEW.revision < OLD.revision OR
           (OLD.id, OLD.program_id, OLD.finding_id, OLD.created_by, OLD.created_at)
           IS DISTINCT FROM (NEW.id, NEW.program_id, NEW.finding_id, NEW.created_by, NEW.created_at)) THEN
            RAISE EXCEPTION 'the subject or the end of a report cannot be changed (% rejected)', TG_OP USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NEW.status IN ('in_review', 'approved') AND NOT EXISTS (
            SELECT 1 FROM report_revision r WHERE r.report_id = NEW.id AND r.revision = NEW.revision
            AND r.finding_id = NEW.finding_id AND r.ready) THEN
            RAISE EXCEPTION 'only a ready revision can be reviewed (% rejected)', TG_OP USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;""",
    ),
    # a permission covers one approved revision; a person notes one submission, once
    "report_submission": (
        "INSERT OR UPDATE OR DELETE",
        """
        IF TG_OP = 'DELETE' OR (TG_OP = 'UPDATE' AND (OLD.sent_at IS NOT NULL OR
           (to_jsonb(OLD) - ARRAY['sent_at', 'sent_by', 'external_reference'])
           IS DISTINCT FROM (to_jsonb(NEW) - ARRAY['sent_at', 'sent_by', 'external_reference']))) THEN
            RAISE EXCEPTION 'a submission permission cannot be changed (% rejected)', TG_OP USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM report_draft d WHERE d.id = NEW.report_id AND d.revision = NEW.revision
            AND d.status = 'approved') THEN
            RAISE EXCEPTION 'only an approved report can be submitted by a person (% rejected)', TG_OP USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;""",
    ),
    # the assets are part of what was read: they are written together with their version or not at all
    "program_asset_insert": (
        None,
        """
        IF NOT EXISTS (SELECT 1 FROM program_policy p WHERE p.id = NEW.policy_id AND p.created_at = now()) THEN
            RAISE EXCEPTION 'assets cannot be added to an existing version (% rejected)', TG_OP USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;""",
    ),
}


_OLD_GUARD = """
        IF TG_OP = 'DELETE' OR OLD.status IN ('rejected', 'withdrawn') OR
           (to_jsonb(OLD) - ARRAY['status', 'approval_id', 'withdrawn_by', 'withdrawn_reason'])
           IS DISTINCT FROM
           (to_jsonb(NEW) - ARRAY['status', 'approval_id', 'withdrawn_by', 'withdrawn_reason']) THEN
            RAISE EXCEPTION 'scope_record content cannot be changed (% rejected)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;"""


def _subjects(*values: str) -> str:
    return f"subject_type IN ({', '.join(repr(v) for v in (*_KEPT_SUBJECTS, *values))})"


def _approval_subjects(*values: str) -> None:
    op.drop_constraint("ck_approval_subject_type", "approval", type_="check")
    op.create_check_constraint("ck_approval_subject_type", "approval", _subjects(*values))


def _refuse_if_used(tables: tuple[str, ...]) -> None:
    """Records of people are not thrown away by a migration."""
    for table in tables:
        query = sa.text(f"SELECT EXISTS (SELECT 1 FROM {table})")  # noqa: S608 - names from this file only
        if op.get_bind().execute(query).scalar_one():
            raise RuntimeError(f"{table} contains records; save and clear them deliberately before this migration")


def upgrade() -> None:
    _refuse_if_used(("scope_record", "scope_decision"))
    op.create_table(
        "bounty_program",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("operator", sa.Text(), nullable=False),
        sa.Column("platform", sa.Text(), nullable=False),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "platform IN ('self_hosted', 'cantina', 'immunefi', 'hackerone', 'other')",
            name="ck_bounty_program_platform",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["app_user.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("slug"),
    )
    op.create_table(
        "program_policy",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("program_id", sa.UUID(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("source_url", sa.Text(), nullable=False),
        sa.Column("source_version", sa.Text(), nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("program_status", sa.Text(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("accepted_classes", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("excluded_classes", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("local_testing", sa.Text(), nullable=False),
        sa.Column("fork_testing", sa.Text(), nullable=False),
        sa.Column("testnet_testing", sa.Text(), nullable=False),
        sa.Column("mainnet_testing", sa.Text(), nullable=False),
        sa.Column("testing_notes", sa.Text(), nullable=False),
        sa.Column("severity_rules", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("severity_notes", sa.Text(), nullable=False),
        sa.Column("disclosure_channel", sa.Text(), nullable=False),
        sa.Column("disclosure_rules", sa.Text(), nullable=False),
        sa.Column("notes", sa.Text(), server_default=sa.text("''"), nullable=False),
        sa.Column("origin", sa.Text(), nullable=False),
        sa.Column("content_sha256", sa.LargeBinary(), nullable=False),
        sa.Column("status", sa.Text(), server_default=sa.text("'pending'"), nullable=False),
        sa.Column("approval_id", sa.UUID(), nullable=True),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("withdrawn_by", sa.UUID(), nullable=True),
        sa.Column("withdrawn_reason", sa.Text(), nullable=True),
        sa.CheckConstraint("(status = 'withdrawn') = (withdrawn_by IS NOT NULL)", name="ck_program_policy_withdrawn"),
        sa.CheckConstraint(
            "fork_testing IN ('permitted', 'forbidden', 'not_stated')", name="ck_program_policy_fork_testing"
        ),
        sa.CheckConstraint(
            "local_testing IN ('permitted', 'forbidden', 'not_stated')", name="ck_program_policy_local_testing"
        ),
        sa.CheckConstraint(
            "mainnet_testing IN ('permitted', 'forbidden', 'not_stated')", name="ck_program_policy_mainnet_testing"
        ),
        sa.CheckConstraint("origin IN ('operator', 'catalog')", name="ck_program_policy_origin"),
        sa.CheckConstraint(
            "program_status IN ('active', 'paused', 'closed', 'not_stated')", name="ck_program_policy_program_status"
        ),
        sa.CheckConstraint("source_url LIKE 'https://%'", name="ck_program_policy_source"),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'rejected', 'withdrawn')", name="ck_program_policy_status"
        ),
        sa.CheckConstraint(
            "status NOT IN ('approved', 'rejected') OR approval_id IS NOT NULL",
            name="ck_program_policy_decided_by_human",
        ),
        sa.CheckConstraint(
            "testnet_testing IN ('permitted', 'forbidden', 'not_stated')", name="ck_program_policy_testnet_testing"
        ),
        sa.CheckConstraint(
            "valid_until > checked_at AND valid_until <= checked_at + interval '90 days'",
            name="ck_program_policy_validity",
        ),
        sa.CheckConstraint("octet_length(content_sha256) = 32", name="ck_program_policy_hash"),
        sa.CheckConstraint("version >= 1", name="ck_program_policy_version"),
        sa.ForeignKeyConstraint(
            ["approval_id"],
            ["approval.id"],
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["app_user.id"],
        ),
        sa.ForeignKeyConstraint(
            ["program_id"],
            ["bounty_program.id"],
        ),
        sa.ForeignKeyConstraint(
            ["withdrawn_by"],
            ["app_user.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("program_id", "version", name="uq_program_policy_version"),
    )
    op.create_table(
        "policy_check",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("policy_id", sa.UUID(), nullable=False),
        sa.Column("outcome", sa.Text(), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("checked_by", sa.UUID(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("outcome IN ('unchanged', 'changed', 'unreachable')", name="ck_policy_check_outcome"),
        sa.ForeignKeyConstraint(
            ["checked_by"],
            ["app_user.id"],
        ),
        sa.ForeignKeyConstraint(
            ["policy_id"],
            ["program_policy.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_policy_check_policy", "policy_check", ["policy_id", "checked_at"], unique=False)
    op.create_table(
        "program_asset",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("policy_id", sa.UUID(), nullable=False),
        sa.Column("asset_type", sa.Text(), nullable=False),
        sa.Column("in_scope", sa.Boolean(), nullable=False),
        sa.Column("label", sa.Text(), nullable=False),
        sa.Column("chain_id", sa.Integer(), nullable=True),
        sa.Column("address", sa.LargeBinary(), nullable=True),
        sa.Column("identifier", sa.Text(), nullable=True),
        sa.Column("source_note", sa.Text(), nullable=False),
        sa.CheckConstraint(
            "(asset_type = 'contract_address') = (chain_id IS NOT NULL AND address IS NOT NULL) AND (address IS NULL OR octet_length(address) = 20) AND (address IS NULL) = (chain_id IS NULL)",
            name="ck_program_asset_address",
        ),
        sa.CheckConstraint(
            "(asset_type = 'contract_address') = (identifier IS NULL)", name="ck_program_asset_identifier"
        ),
        sa.CheckConstraint(
            "asset_type IN ('contract_address', 'repository', 'domain', 'other')", name="ck_program_asset_type"
        ),
        sa.ForeignKeyConstraint(
            ["chain_id"],
            ["chain.id"],
        ),
        sa.ForeignKeyConstraint(
            ["policy_id"],
            ["program_policy.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_program_asset_address", "program_asset", ["chain_id", "address"], unique=False)
    op.create_index("ix_program_asset_policy", "program_asset", ["policy_id"], unique=False)
    op.drop_index(op.f("ix_scope_record_contract"), table_name="scope_record")
    op.drop_table("scope_record")
    op.execute("DROP FUNCTION scope_record_guard()")
    _approval_subjects("program_policy", "report_submission")
    op.drop_constraint("ck_scope_decision_has_basis", "scope_decision", type_="check")
    op.drop_constraint("ck_scope_decision_stage", "scope_decision", type_="check")
    op.add_column("scope_decision", sa.Column("membership", sa.Text(), nullable=False))
    op.add_column("scope_decision", sa.Column("program_id", sa.UUID(), nullable=True))
    op.add_column("scope_decision", sa.Column("policy_ids", postgresql.ARRAY(sa.UUID()), nullable=False))
    op.create_unique_constraint("uq_scope_decision_membership", "scope_decision", ["id", "membership"])
    op.create_foreign_key("scope_decision_program_id_fkey", "scope_decision", "bounty_program", ["program_id"], ["id"])
    op.drop_column("scope_decision", "record_ids")
    op.create_check_constraint(
        "ck_scope_decision_stage", "scope_decision", "stage IN ('request', 'execution', 'report')"
    )
    op.create_check_constraint(
        "ck_scope_decision_membership", "scope_decision", "membership IN ('in_scope', 'out_of_scope', 'unknown')"
    )
    op.create_check_constraint(
        "ck_scope_decision_in_scope", "scope_decision", "result <> 'IN_SCOPE' OR membership = 'in_scope'"
    )
    op.create_check_constraint(
        "ck_scope_decision_has_basis", "scope_decision", "membership = 'unknown' OR cardinality(policy_ids) > 0"
    )
    op.create_table(
        "report_draft",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("program_id", sa.UUID(), nullable=False),
        sa.Column("finding_id", sa.UUID(), nullable=False),
        sa.Column("status", sa.Text(), server_default=sa.text("'draft'"), nullable=False),
        sa.Column("revision", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("approval_id", sa.UUID(), nullable=True),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "(status = 'approved') = (approval_id IS NOT NULL)", name="ck_report_draft_approved_by_human"
        ),
        sa.CheckConstraint("status IN ('draft', 'in_review', 'approved', 'withdrawn')", name="ck_report_draft_status"),
        sa.CheckConstraint("revision >= 1", name="ck_report_draft_revision"),
        sa.ForeignKeyConstraint(
            ["approval_id"],
            ["approval.id"],
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["app_user.id"],
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["finding.id"],
        ),
        sa.ForeignKeyConstraint(
            ["program_id"],
            ["bounty_program.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_report_draft_finding", "report_draft", ["finding_id"], unique=False)
    op.create_index(
        "uq_report_draft_open",
        "report_draft",
        ["program_id", "finding_id"],
        unique=True,
        postgresql_where=sa.text("status <> 'withdrawn'"),
    )
    op.create_table(
        "report_revision",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("report_id", sa.UUID(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("finding_id", sa.UUID(), nullable=False),
        sa.Column("finding_revision", sa.Integer(), nullable=False),
        sa.Column("policy_id", sa.UUID(), nullable=False),
        sa.Column("scope_decision_id", sa.UUID(), nullable=False),
        sa.Column("scope_membership", sa.Text(), nullable=False),
        sa.Column("validation_run_id", sa.UUID(), nullable=True),
        sa.Column("validation_result", sa.Text(), nullable=True),
        sa.Column("content", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("problems", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("ready", sa.Boolean(), nullable=False),
        sa.Column("document_artifact_id", sa.UUID(), nullable=False),
        sa.Column("document_sha256", sa.LargeBinary(), nullable=False),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "NOT ready OR (validation_run_id IS NOT NULL AND validation_result IS NOT NULL AND validation_result = 'REPRODUCED_LOCALLY' AND problems = '[]'::jsonb)",
            name="ck_report_revision_ready_needs_reproduction",
        ),
        sa.CheckConstraint("scope_membership = 'in_scope'", name="ck_report_revision_in_scope"),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["app_user.id"],
        ),
        sa.ForeignKeyConstraint(
            ["document_artifact_id"],
            ["artifact.id"],
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["finding.id"],
        ),
        sa.ForeignKeyConstraint(
            ["policy_id"],
            ["program_policy.id"],
        ),
        sa.ForeignKeyConstraint(
            ["report_id"],
            ["report_draft.id"],
        ),
        sa.ForeignKeyConstraint(
            ["scope_decision_id", "scope_membership"],
            ["scope_decision.id", "scope_decision.membership"],
            name="fk_report_revision_scope",
        ),
        sa.ForeignKeyConstraint(
            ["validation_run_id", "finding_id", "validation_result"],
            ["validation_run.id", "validation_run.validated_finding_id", "validation_run.result"],
            name="fk_report_revision_validation",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("report_id", "revision", name="uq_report_revision"),
    )
    op.create_table(
        "report_export",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("report_id", sa.UUID(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("report_status", sa.Text(), nullable=False),
        sa.Column("format", sa.Text(), nullable=False),
        sa.Column("artifact_id", sa.UUID(), nullable=False),
        sa.Column("sha256", sa.LargeBinary(), nullable=False),
        sa.Column("exported_by", sa.UUID(), nullable=False),
        sa.Column("exported_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("format IN ('markdown', 'json')", name="ck_report_export_format"),
        sa.CheckConstraint(
            "report_status IN ('draft', 'in_review', 'approved', 'withdrawn')", name="ck_report_export_status"
        ),
        sa.ForeignKeyConstraint(
            ["artifact_id"],
            ["artifact.id"],
        ),
        sa.ForeignKeyConstraint(
            ["exported_by"],
            ["app_user.id"],
        ),
        sa.ForeignKeyConstraint(
            ["report_id", "revision"],
            ["report_revision.report_id", "report_revision.revision"],
            name="fk_report_export_revision",
        ),
        sa.ForeignKeyConstraint(
            ["report_id"],
            ["report_draft.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "report_submission",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("report_id", sa.UUID(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("channel", sa.Text(), nullable=False),
        sa.Column("approval_id", sa.UUID(), nullable=False),
        sa.Column("authorized_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sent_by", sa.UUID(), nullable=True),
        sa.Column("external_reference", sa.Text(), nullable=True),
        sa.CheckConstraint(
            "expires_at > authorized_at AND expires_at <= authorized_at + interval '7 days'",
            name="ck_report_submission_expiry",
        ),
        sa.CheckConstraint(
            "(sent_at IS NULL) = (sent_by IS NULL) AND (sent_at IS NULL) = (external_reference IS NULL) AND (sent_at IS NULL OR (sent_at >= authorized_at AND sent_at < expires_at))",
            name="ck_report_submission_sent",
        ),
        sa.ForeignKeyConstraint(
            ["approval_id"],
            ["approval.id"],
        ),
        sa.ForeignKeyConstraint(
            ["report_id", "revision"],
            ["report_revision.report_id", "report_revision.revision"],
            name="fk_report_submission_revision",
        ),
        sa.ForeignKeyConstraint(
            ["report_id"],
            ["report_draft.id"],
        ),
        sa.ForeignKeyConstraint(
            ["sent_by"],
            ["app_user.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "uq_report_submission_revision",
        "report_submission",
        ["report_id", "revision"],
        unique=True,
        postgresql_where=sa.text("sent_at IS NOT NULL"),
    )
    for table in _INSERT_ONLY:
        op.execute(
            f"CREATE TRIGGER {table}_guard BEFORE UPDATE OR DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION finding_history_reject_change()"
        )
    for name, (events, body) in _FUNCTIONS.items():
        op.execute(f"CREATE FUNCTION {name}_guard() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN {body} END; $$")
        if events is not None:
            op.execute(
                f"CREATE TRIGGER {name}_guard BEFORE {events} ON {name} FOR EACH ROW EXECUTE FUNCTION {name}_guard()"
            )
    op.execute(
        "CREATE TRIGGER program_asset_insert BEFORE INSERT ON program_asset "
        "FOR EACH ROW EXECUTE FUNCTION program_asset_insert_guard()"
    )
    for table in (*_INSERT_ONLY, "program_policy", "report_draft", "report_submission"):
        op.execute(
            f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION finding_history_reject_change()"
        )


def downgrade() -> None:
    _refuse_if_used(("bounty_program", "scope_decision"))
    op.drop_index(
        "uq_report_submission_revision", table_name="report_submission", postgresql_where=sa.text("sent_at IS NOT NULL")
    )
    op.drop_table("report_submission")
    op.drop_table("report_export")
    op.drop_table("report_revision")
    op.drop_index("uq_report_draft_open", table_name="report_draft", postgresql_where=sa.text("status <> 'withdrawn'"))
    op.drop_index("ix_report_draft_finding", table_name="report_draft")
    op.drop_table("report_draft")
    op.drop_index("ix_program_asset_policy", table_name="program_asset")
    op.drop_index("ix_program_asset_address", table_name="program_asset")
    op.drop_table("program_asset")
    op.drop_index("ix_policy_check_policy", table_name="policy_check")
    op.drop_table("policy_check")
    for check in ("stage", "membership", "in_scope", "has_basis"):
        op.drop_constraint(f"ck_scope_decision_{check}", "scope_decision", type_="check")
    op.add_column(
        "scope_decision", sa.Column("record_ids", postgresql.ARRAY(sa.UUID()), autoincrement=False, nullable=False)
    )
    op.drop_constraint("scope_decision_program_id_fkey", "scope_decision", type_="foreignkey")
    op.drop_constraint("uq_scope_decision_membership", "scope_decision", type_="unique")
    op.drop_column("scope_decision", "policy_ids")
    op.drop_column("scope_decision", "program_id")
    op.drop_column("scope_decision", "membership")
    op.drop_table("program_policy")
    op.drop_table("bounty_program")
    for name in _FUNCTIONS:
        op.execute(f"DROP FUNCTION {name}_guard()")
    op.create_table(
        "scope_record",
        sa.Column("id", sa.UUID(), autoincrement=False, nullable=False),
        sa.Column("contract_id", sa.UUID(), autoincrement=False, nullable=False),
        sa.Column("program_name", sa.TEXT(), autoincrement=False, nullable=False),
        sa.Column("policy_url", sa.TEXT(), autoincrement=False, nullable=False),
        sa.Column("policy_excerpt", sa.TEXT(), autoincrement=False, nullable=False),
        sa.Column("captured_at", postgresql.TIMESTAMP(timezone=True), autoincrement=False, nullable=False),
        sa.Column("valid_until", postgresql.TIMESTAMP(timezone=True), autoincrement=False, nullable=False),
        sa.Column("verdict", sa.TEXT(), autoincrement=False, nullable=False),
        sa.Column("local_testing", sa.TEXT(), autoincrement=False, nullable=False),
        sa.Column("status", sa.TEXT(), server_default=sa.text("'pending'::text"), autoincrement=False, nullable=False),
        sa.Column("approval_id", sa.UUID(), autoincrement=False, nullable=True),
        sa.Column("created_by", sa.UUID(), autoincrement=False, nullable=False),
        sa.Column(
            "created_at",
            postgresql.TIMESTAMP(timezone=True),
            server_default=sa.text("now()"),
            autoincrement=False,
            nullable=False,
        ),
        sa.Column("withdrawn_by", sa.UUID(), autoincrement=False, nullable=True),
        sa.Column("withdrawn_reason", sa.TEXT(), autoincrement=False, nullable=True),
        sa.CheckConstraint(
            "(status <> ALL (ARRAY['approved'::text, 'rejected'::text])) OR approval_id IS NOT NULL",
            name=op.f("ck_scope_record_decided_by_human"),
        ),
        sa.CheckConstraint(
            "(status = 'withdrawn'::text) = (withdrawn_by IS NOT NULL)", name=op.f("ck_scope_record_withdrawn")
        ),
        sa.CheckConstraint(
            "local_testing = ANY (ARRAY['permitted'::text, 'forbidden'::text, 'not_stated'::text])",
            name=op.f("ck_scope_record_testing"),
        ),
        sa.CheckConstraint(
            "status = ANY (ARRAY['pending'::text, 'approved'::text, 'rejected'::text, 'withdrawn'::text])",
            name=op.f("ck_scope_record_status"),
        ),
        sa.CheckConstraint(
            "valid_until > captured_at AND valid_until <= (captured_at + '90 days'::interval)",
            name=op.f("ck_scope_record_validity"),
        ),
        sa.CheckConstraint(
            "verdict = ANY (ARRAY['in_scope'::text, 'out_of_scope'::text])", name=op.f("ck_scope_record_verdict")
        ),
        sa.ForeignKeyConstraint(["approval_id"], ["approval.id"], name=op.f("scope_record_approval_id_fkey")),
        sa.ForeignKeyConstraint(["contract_id"], ["contract.id"], name=op.f("scope_record_contract_id_fkey")),
        sa.ForeignKeyConstraint(["created_by"], ["app_user.id"], name=op.f("scope_record_created_by_fkey")),
        sa.ForeignKeyConstraint(["withdrawn_by"], ["app_user.id"], name=op.f("scope_record_withdrawn_by_fkey")),
        sa.PrimaryKeyConstraint("id", name=op.f("scope_record_pkey")),
    )
    op.create_index(op.f("ix_scope_record_contract"), "scope_record", ["contract_id", "status"], unique=False)
    op.create_check_constraint("ck_scope_decision_stage", "scope_decision", "stage IN ('request', 'execution')")
    op.create_check_constraint(
        "ck_scope_decision_has_basis", "scope_decision", "result <> 'IN_SCOPE' OR cardinality(record_ids) > 0"
    )
    op.execute("DELETE FROM approval WHERE subject_type IN ('program_policy', 'report_submission')")
    _approval_subjects("scope_record")
    op.execute(
        f"CREATE FUNCTION scope_record_guard() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN {_OLD_GUARD} END; $$"
    )
    op.execute(
        "CREATE TRIGGER scope_record_guard BEFORE UPDATE OR DELETE ON scope_record "
        "FOR EACH ROW EXECUTE FUNCTION scope_record_guard()"
    )
    op.execute(
        "CREATE TRIGGER scope_record_no_truncate BEFORE TRUNCATE ON scope_record "
        "FOR EACH STATEMENT EXECUTE FUNCTION finding_history_reject_change()"
    )
