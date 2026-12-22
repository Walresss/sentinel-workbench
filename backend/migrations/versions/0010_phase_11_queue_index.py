"""The index of the review queue follows its order (ADR-044).

The queue lists the highest priority first and the oldest finding first within a priority. The old index had both columns
in the same direction, so PostgreSQL sorted the whole table for every page. No data changes.

Revision ID: 0010
Revises: 0009
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_index("ix_finding_queue", table_name="finding")
    op.create_index("ix_finding_queue", "finding", [sa.text("priority DESC"), "id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_finding_queue", table_name="finding")
    op.create_index("ix_finding_queue", "finding", ["priority", "id"], unique=False)
