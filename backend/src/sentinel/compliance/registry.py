"""Load ``config/compliance/registry.yaml`` and sync it into ``compliance_component``."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from sentinel.db.models import COMPONENT_KINDS
from sentinel.db.repositories import ComplianceRepository

CommercialStatus = Literal[
    "ALLOWED",
    "ALLOWED_WITH_OBLIGATIONS",
    "REQUIRES_PAID_PLAN",
    "REQUIRES_AGREEMENT",
    "REVIEW_REQUIRED",
    "PROHIBITED",
]


class RegistryEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^[a-z_]+:[A-Za-z0-9._<>-]+$")
    kind: str
    name: str
    commercial_status: CommercialStatus
    evaluation_allowed: bool
    # ADR-036: status under the terms for personal, non-commercial research; None = same as commercial_status.
    personal_status: CommercialStatus | None = None
    personal_obligations: dict[str, Any] = Field(default_factory=dict)
    checked_at: date
    licence_spdx: str | None = None
    declared_licence: str | None = None
    upstream_url: str | None = None
    terms_url: str | None = None
    terms_version: str | None = None
    distribution: str | None = None
    version: str | None = None
    scope: Literal["runtime", "dev", "planned"] | None = None
    purposes: dict[str, str] = Field(default_factory=dict)
    obligations: dict[str, Any] = Field(default_factory=dict)
    data_handling: dict[str, Any] | None = None

    @field_validator("kind")
    @classmethod
    def _kind(cls, v: str) -> str:
        if v not in COMPONENT_KINDS:
            raise ValueError(f"unknown kind {v!r}")
        return v


class Registry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1]
    components: tuple[RegistryEntry, ...]
    revision: str = ""

    def by_id(self) -> dict[str, RegistryEntry]:
        return {c.id: c for c in self.components}


def load_registry(path: Path) -> Registry:
    raw = path.read_bytes()
    data = yaml.safe_load(raw)
    registry = Registry.model_validate({**data, "revision": hashlib.sha256(raw).hexdigest()[:16]})
    ids = [c.id for c in registry.components]
    duplicates = {i for i in ids if ids.count(i) > 1}
    if duplicates:
        raise ValueError(f"duplicate registry ids: {sorted(duplicates)}")
    return registry


@dataclass(frozen=True)
class SyncReport:
    revision: str
    upserted: int
    stale_ids: tuple[str, ...]  # in the DB but no longer in the file (kept; referenced rows may exist)


def sync_registry(session: Session, registry: Registry) -> SyncReport:
    repo = ComplianceRepository(session)
    now = datetime.now(UTC)
    for entry in registry.components:
        repo.upsert(
            {
                "id": entry.id,
                "kind": entry.kind,
                "name": entry.name,
                "upstream_url": entry.upstream_url,
                "licence_spdx": entry.licence_spdx,
                "terms_url": entry.terms_url,
                "terms_version": entry.terms_version,
                "commercial_status": entry.commercial_status,
                "evaluation_allowed": entry.evaluation_allowed,
                "personal_status": entry.personal_status,
                "personal_obligations": entry.personal_obligations,
                "purposes": entry.purposes,
                "obligations": entry.obligations,
                "data_handling": entry.data_handling,
                "checked_at": entry.checked_at,
                "registry_revision": registry.revision,
                "updated_at": now,
            }
        )
    stale = tuple(sorted(repo.ids() - {c.id for c in registry.components}))
    # A component removed from the file must not stay usable: mark it PROHIBITED until re-registered.
    for component_id in stale:
        component = repo.get(component_id)
        if component is not None:
            component.commercial_status = "PROHIBITED"
            component.personal_status = "PROHIBITED"
            component.evaluation_allowed = False
            component.registry_revision = registry.revision
    session.flush()
    return SyncReport(revision=registry.revision, upserted=len(registry.components), stale_ids=stale)
