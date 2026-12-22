"""Programme facts kept in the repository (``config/programs/*.yaml``), written by hand from official pages.

Importing a file only records it: the version is pending and permits nothing until a lead who did not import it has
compared it with the official source. A file that was read too long ago cannot be imported any more (``checked_at``).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy.orm import Session

from sentinel.auth.service import Principal
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import ProgramPolicy
from sentinel.db.repositories import ScopeRepository
from sentinel.scope.programs import MAX_AGE_AT_RECORDING, PolicyIn, ProgramIn, ProgramService

_MAX_BYTES = 256 * 1024


class ProgramFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1]
    program: ProgramIn
    policy: PolicyIn


@dataclass(frozen=True)
class Imported:
    policy: ProgramPolicy
    created: bool  # False: the newest stored version already says exactly this


def load_programs(directory: Path) -> dict[str, ProgramFile]:
    found: dict[str, ProgramFile] = {}
    for path in sorted(directory.glob("*.yaml")):
        raw = path.read_bytes()
        if len(raw) > _MAX_BYTES:
            raise _bad(path, f"larger than {_MAX_BYTES} bytes")
        try:
            entry = ProgramFile.model_validate(yaml.safe_load(raw))
        except ValidationError as exc:
            first: Any = exc.errors()[0]
            raise _bad(path, f"{'.'.join(map(str, first['loc']))}: {first['msg']}") from None
        except (yaml.YAMLError, UnicodeDecodeError):
            raise _bad(path, "not valid YAML") from None
        except SentinelError as exc:
            raise _bad(path, exc.safe_message) from None
        if entry.program.slug != path.stem:
            raise _bad(path, "the file name must be the programme slug")
        found[entry.program.slug] = entry
    return found


def import_program(session: Session, entry: ProgramFile, *, principal: Principal) -> Imported:
    service, repo = ProgramService(session), ScopeRepository(session)
    program = repo.program_by_slug(entry.program.slug) or service.create(entry.program, principal=principal)
    versions = repo.policies([program.id])
    if versions and versions[-1].content_sha256 == entry.policy.sha256() and versions[-1].status != "rejected":
        return Imported(versions[-1], created=False)
    return Imported(service.add_policy(program.id, entry.policy, principal=principal, origin="catalog"), created=True)


@dataclass(frozen=True)
class CatalogEntry:
    slug: str
    name: str
    operator: str
    source_url: str
    checked_at: datetime
    importable_until: datetime
    importable: bool
    eligible_assets: int
    excluded_assets: int
    program_id: uuid.UUID | None
    stored_version: int | None
    stored_status: str | None


def catalog_entries(session: Session, directory: Path) -> list[CatalogEntry]:
    repo, now = ScopeRepository(session), datetime.now(UTC)
    entries = []
    for slug, file in load_programs(directory).items():
        program = repo.program_by_slug(slug)
        versions = repo.policies([program.id]) if program else []
        same = next((v for v in reversed(versions) if v.content_sha256 == file.policy.sha256()), None)
        until = min(file.policy.checked_at + MAX_AGE_AT_RECORDING, file.policy.valid_until)
        entries.append(
            CatalogEntry(
                slug=slug, name=file.program.name, operator=file.program.operator, source_url=file.policy.source_url,
                checked_at=file.policy.checked_at, importable_until=until, importable=now < until,
                eligible_assets=sum(a.in_scope for a in file.policy.assets),
                excluded_assets=sum(not a.in_scope for a in file.policy.assets),
                program_id=program.id if program else None,
                stored_version=same.version if same else None, stored_status=same.status if same else None,
            )
        )  # fmt: skip
    return entries


def import_from_catalog(session: Session, directory: Path, slug: str, *, principal: Principal) -> Imported:
    entry = load_programs(directory).get(slug)
    if entry is None:
        raise SentinelError(ErrorClass.NOT_FOUND, "no such file in the programme catalogue")
    return import_program(session, entry, principal=principal)


def _bad(path: Path, message: str) -> SentinelError:
    return SentinelError(ErrorClass.INVALID_INPUT, f"{path.name}: {message}")
