"""Reviews of a whole source version by a model (ADR-046).

An AI run belongs to a source version and, unless it reviews the whole source, to one of its findings. The estimated
cost of every run is stored, because the daily limit is computed from it.

Revision ID: 0012
Revises: 0011
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TASKS = "'finding_review', 'pattern_review', 'correlation', 'test_proposal'"


def upgrade() -> None:
    op.add_column("ai_run", sa.Column("snapshot_id", sa.Uuid(), nullable=True))
    op.execute("UPDATE ai_run SET snapshot_id = f.snapshot_id FROM finding f WHERE f.id = ai_run.finding_id")
    op.alter_column("ai_run", "snapshot_id", nullable=False)
    op.create_foreign_key("ai_run_snapshot_id_fkey", "ai_run", "source_snapshot", ["snapshot_id"], ["id"])
    op.add_column("ai_run", sa.Column("cost_usd", sa.Numeric(12, 6), nullable=False, server_default=sa.text("0")))
    op.alter_column("ai_run", "finding_id", nullable=True)
    op.alter_column("ai_output", "finding_id", nullable=True)
    op.drop_constraint("ck_ai_run_task", "ai_run", type_="check")
    op.create_check_constraint("ck_ai_run_task", "ai_run", f"task IN ({_TASKS}, 'source_review')")
    op.create_check_constraint("ck_ai_run_subject", "ai_run", "(task = 'source_review') = (finding_id IS NULL)")
    op.create_check_constraint("ck_ai_run_cost", "ai_run", "cost_usd >= 0")
    op.create_index("ix_ai_run_snapshot", "ai_run", ["snapshot_id", "started_at"])
    op.create_index("ix_ai_run_started", "ai_run", ["started_at"])


def downgrade() -> None:
    """Fails while a review of a whole source version is stored: history is not rewritten."""
    op.drop_index("ix_ai_run_started", "ai_run")
    op.drop_index("ix_ai_run_snapshot", "ai_run")
    op.drop_constraint("ck_ai_run_cost", "ai_run", type_="check")
    op.drop_constraint("ck_ai_run_subject", "ai_run", type_="check")
    op.drop_constraint("ck_ai_run_task", "ai_run", type_="check")
    op.create_check_constraint("ck_ai_run_task", "ai_run", f"task IN ({_TASKS})")
    op.alter_column("ai_output", "finding_id", nullable=False)
    op.alter_column("ai_run", "finding_id", nullable=False)
    op.drop_column("ai_run", "cost_usd")
    op.drop_constraint("ai_run_snapshot_id_fkey", "ai_run", type_="foreignkey")
    op.drop_column("ai_run", "snapshot_id")
