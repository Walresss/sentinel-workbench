"""ADR-036: personal non-commercial research usage mode and evidence classes.

- usage_mode CHECK constraints accept 'personal_non_commercial_research' (raw_response, job, discovery_observation,
  campaign);
- compliance_component.personal_status / personal_obligations: a component's status under the terms that apply to
  personal, non-commercial research (NULL = same as commercial_status);
- discovery_observation.evidence_class: third-party metadata vs on-chain observation vs curated reference vs operator
  assertion vs Sentinel analysis vs AI suggestion, backfilled from the method.

Revision ID: 0004
Revises: 0003
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_STATUSES = (
    "'ALLOWED', 'ALLOWED_WITH_OBLIGATIONS', 'REQUIRES_PAID_PLAN', 'REQUIRES_AGREEMENT', 'REVIEW_REQUIRED', 'PROHIBITED'"
)
_MODES_NEW = "usage_mode IN ('personal_non_commercial_research', 'commercial', 'evaluation')"
_MODES_OLD = "usage_mode IN ('commercial', 'evaluation')"
_MODE_CHECKS = (
    ("raw_response", "ck_raw_response_usage_mode"),
    ("job", "ck_job_usage_mode"),
    ("discovery_observation", "ck_observation_usage_mode"),
    ("campaign", "ck_campaign_usage_mode"),
)
_CLASSES = (
    "'third_party_metadata', 'onchain_observation', 'curated_reference', 'operator_assertion', "
    "'sentinel_analysis', 'ai_suggestion'"
)
_BACKFILL = """
UPDATE discovery_observation SET evidence_class = CASE method
    WHEN 'seed' THEN 'curated_reference'
    WHEN 'registry' THEN 'onchain_observation'
    WHEN 'factory' THEN 'onchain_observation'
    WHEN 'event_index' THEN 'onchain_observation'
    WHEN 'deployment' THEN 'onchain_observation'
    WHEN 'chain_metadata' THEN 'third_party_metadata'
    WHEN 'provider_listing' THEN 'third_party_metadata'
    WHEN 'operator_target' THEN 'operator_assertion'
    WHEN 'ai_suggestion' THEN 'ai_suggestion'
    WHEN 'reorg_retraction' THEN 'sentinel_analysis'
END
"""


def upgrade() -> None:
    for table, name in _MODE_CHECKS:
        op.drop_constraint(name, table, type_="check")
        op.create_check_constraint(name, table, _MODES_NEW)

    op.add_column("compliance_component", sa.Column("personal_status", sa.Text(), nullable=True))
    op.add_column(
        "compliance_component",
        sa.Column(
            "personal_obligations",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
    )
    op.create_check_constraint(
        "ck_compliance_component_personal_status",
        "compliance_component",
        f"personal_status IS NULL OR personal_status IN ({_STATUSES})",
    )

    op.add_column("discovery_observation", sa.Column("evidence_class", sa.Text(), nullable=True))
    op.execute(_BACKFILL)
    op.alter_column("discovery_observation", "evidence_class", nullable=False)
    op.create_check_constraint(
        "ck_observation_evidence_class", "discovery_observation", f"evidence_class IN ({_CLASSES})"
    )


def downgrade() -> None:
    op.drop_constraint("ck_observation_evidence_class", "discovery_observation", type_="check")
    op.drop_column("discovery_observation", "evidence_class")
    op.drop_constraint("ck_compliance_component_personal_status", "compliance_component", type_="check")
    op.drop_column("compliance_component", "personal_obligations")
    op.drop_column("compliance_component", "personal_status")
    for table, name in _MODE_CHECKS:
        op.drop_constraint(name, table, type_="check")
        op.create_check_constraint(name, table, _MODES_OLD)  # fails if personal-mode rows exist (intended)
