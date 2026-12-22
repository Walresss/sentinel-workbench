"""Analysis runs: tool_run and tool_finding.

Generated with ``alembic revision --autogenerate`` against migration 0005 and reviewed.

Revision ID: 0006
Revises: 0005
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "tool_run",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("job_id", sa.UUID(), nullable=False),
        sa.Column("snapshot_id", sa.UUID(), nullable=False),
        sa.Column("input_bundle_sha256", sa.LargeBinary(), nullable=False),
        sa.Column("profile_id", sa.Text(), nullable=False),
        sa.Column("tool", sa.Text(), nullable=False),
        sa.Column("tool_version", sa.Text(), nullable=True),
        sa.Column("image_digest", sa.Text(), nullable=True),
        sa.Column("argv", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("isolation", sa.Text(), nullable=False),
        sa.Column("limits", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("status", sa.Text(), nullable=False),
        sa.Column("status_reason", sa.Text(), server_default=sa.text("''"), nullable=False),
        sa.Column("error_class", sa.Text(), nullable=True),
        sa.Column("exit_code", sa.BigInteger(), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("cpu_seconds", sa.Numeric(), nullable=True),
        sa.Column("max_rss_bytes", sa.BigInteger(), nullable=True),
        sa.Column("output_truncated", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("stdout_artifact_id", sa.UUID(), nullable=True),
        sa.Column("stderr_artifact_id", sa.UUID(), nullable=True),
        sa.Column("finding_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("usage_mode", sa.Text(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "finding_count = 0 OR status IN ('COMPLETED', 'COMPLETED_WITH_ERRORS')",
            name="ck_tool_run_no_phantom_findings",
        ),
        sa.CheckConstraint("isolation IN ('none', 'limited_process', 'container')", name="ck_tool_run_isolation"),
        sa.CheckConstraint(
            "status IN ('RUNNING', 'COMPLETED', 'COMPLETED_WITH_ERRORS', 'FAILED', 'TIMED_OUT', 'TOOL_UNAVAILABLE', 'CANCELLED')",
            name="ck_tool_run_status",
        ),
        sa.CheckConstraint(
            "usage_mode IN ('personal_non_commercial_research', 'commercial', 'evaluation')",
            name="ck_tool_run_usage_mode",
        ),
        sa.CheckConstraint("octet_length(input_bundle_sha256) = 32", name="ck_tool_run_input_len"),
        sa.ForeignKeyConstraint(
            ["job_id"],
            ["job.id"],
        ),
        sa.ForeignKeyConstraint(
            ["snapshot_id"],
            ["source_snapshot.id"],
        ),
        sa.ForeignKeyConstraint(
            ["stderr_artifact_id"],
            ["artifact.id"],
        ),
        sa.ForeignKeyConstraint(
            ["stdout_artifact_id"],
            ["artifact.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_tool_run_job", "tool_run", ["job_id"], unique=False)
    op.create_index("ix_tool_run_snapshot", "tool_run", ["snapshot_id", "started_at"], unique=False)
    op.create_table(
        "tool_finding",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("tool_run_id", sa.UUID(), nullable=False),
        sa.Column("detector_id", sa.Text(), nullable=False),
        sa.Column("category", sa.Text(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("tool_severity", sa.Text(), nullable=False),
        sa.Column("tool_confidence", sa.Text(), nullable=False),
        sa.Column("locations", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("excerpt", sa.Text(), nullable=False),
        sa.Column("fingerprint", sa.LargeBinary(), nullable=False),
        sa.Column("raw", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.CheckConstraint("octet_length(fingerprint) = 32", name="ck_tool_finding_fingerprint_len"),
        sa.ForeignKeyConstraint(
            ["tool_run_id"],
            ["tool_run.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_tool_finding_fingerprint", "tool_finding", ["fingerprint"], unique=False)
    op.create_index("ix_tool_finding_run", "tool_finding", ["tool_run_id", "id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_tool_finding_run", table_name="tool_finding")
    op.drop_index("ix_tool_finding_fingerprint", table_name="tool_finding")
    op.drop_table("tool_finding")
    op.drop_index("ix_tool_run_snapshot", table_name="tool_run")
    op.drop_index("ix_tool_run_job", table_name="tool_run")
    op.drop_table("tool_run")
