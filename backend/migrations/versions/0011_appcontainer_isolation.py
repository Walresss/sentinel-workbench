"""Runs in the Windows AppContainer (ADR-045).

Adds the value ``appcontainer`` to the isolation of analysis and validation runs. The database itself refuses such a
run without the digest of its pinned tools, and such a validation of anything but an owned demonstration contract.

Revision ID: 0011
Revises: 0010
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_OUTCOME = (
    "result IS NULL OR result NOT IN ('REPRODUCED_LOCALLY', 'NOT_REPRODUCED', 'INCONCLUSIVE') OR "
    "({isolation} AND image_digest IS NOT NULL AND framework_version IS NOT NULL "
    "AND evidence_artifact_id IS NOT NULL AND started_at IS NOT NULL "
    "AND (subject_kind = 'fixture' OR scope_result = 'IN_SCOPE'))"
)


def _replace(table: str, name: str, condition: str) -> None:
    op.drop_constraint(name, table, type_="check")
    op.create_check_constraint(name, table, condition)


def upgrade() -> None:
    _replace(
        "tool_run", "ck_tool_run_isolation", "isolation IN ('none', 'limited_process', 'container', 'appcontainer')"
    )
    op.create_check_constraint(
        "ck_tool_run_pinned_tools", "tool_run", "isolation <> 'appcontainer' OR image_digest IS NOT NULL"
    )
    _replace("validation_run", "ck_validation_run_isolation", "isolation IN ('none', 'container', 'appcontainer')")
    _replace(
        "validation_run",
        "ck_validation_run_outcome_needs_evidence",
        _OUTCOME.format(isolation="isolation IN ('container', 'appcontainer')"),
    )
    op.create_check_constraint(
        "ck_validation_run_owned_only", "validation_run", "isolation <> 'appcontainer' OR subject_kind = 'fixture'"
    )


def downgrade() -> None:
    """Fails while a run of the AppContainer is stored: history is not rewritten."""
    op.drop_constraint("ck_validation_run_owned_only", "validation_run", type_="check")
    _replace(
        "validation_run",
        "ck_validation_run_outcome_needs_evidence",
        _OUTCOME.format(isolation="isolation = 'container'"),
    )
    _replace("validation_run", "ck_validation_run_isolation", "isolation IN ('none', 'container')")
    op.drop_constraint("ck_tool_run_pinned_tools", "tool_run", type_="check")
    _replace("tool_run", "ck_tool_run_isolation", "isolation IN ('none', 'limited_process', 'container')")
