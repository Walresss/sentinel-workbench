"""Owned demonstration fixtures: contracts of this repository with a known answer (``fixtures/validation``).

The manifest lists every file with its SHA-256. A missing, changed or unlisted file stops loading, so a run can never
claim to have tested a fixture that is not the reviewed one.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.validation.project import TEST_PATH, Project, fixture_project

MANIFEST = "manifest.yaml"
_MAX_FILE_BYTES = 64 * 1024
_Sha = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
_Text = Annotated[str, StringConstraints(min_length=3, max_length=500)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class FixtureFile(_Strict):
    path: str = Field(pattern=r"^(src|test)/[A-Za-z0-9]{1,60}(\.t)?\.sol$")
    source: str = Field(pattern=r"^[a-z0-9_]{1,60}/[A-Za-z0-9]{1,60}(\.t)?\.sol$")
    sha256: _Sha


class Fixture(_Strict):
    id: str = Field(pattern=r"^[a-z][a-z0-9-]{2,60}-(vulnerable|safe)$")
    title: _Text
    variant: Literal["vulnerable", "safe"]
    category: str = Field(pattern=r"^[a-z][a-z0-9-]{1,60}$")
    taxonomy_refs: list[str]
    statement: _Text
    preconditions: list[_Text] = Field(min_length=1, max_length=20)
    expected_result: Literal["REPRODUCED_LOCALLY", "NOT_REPRODUCED"]
    files: list[FixtureFile] = Field(min_length=2, max_length=20)


class _Manifest(_Strict):
    schema_version: Literal[1]
    licence: Literal["MIT"]
    compiler_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    evm_version: str = Field(pattern=r"^[a-z]{3,20}$")
    fixtures: list[Fixture] = Field(min_length=1)


@dataclass(frozen=True)
class LoadedFixture:
    spec: Fixture
    project: Project
    sha256: bytes  # over every file path and file hash


def _bad(message: str) -> SentinelError:
    return SentinelError(ErrorClass.PERMANENT, f"validation fixtures are not usable: {message}")


def load_fixtures(root: Path) -> dict[str, LoadedFixture]:
    try:
        manifest = _Manifest.model_validate(yaml.safe_load((root / MANIFEST).read_text("utf-8")))
    except (OSError, ValueError, ValidationError, yaml.YAMLError) as exc:
        raise _bad(f"{MANIFEST}: {type(exc).__name__}") from None
    loaded: dict[str, LoadedFixture] = {}
    listed = {f.source for spec in manifest.fixtures for f in spec.files}
    present = {p.relative_to(root).as_posix() for p in root.rglob("*.sol")}
    if listed != present:
        raise _bad(f"manifest and directory differ: {', '.join(sorted(listed ^ present)[:5])}")
    for spec in manifest.fixtures:
        if spec.id in loaded:
            raise _bad(f"{spec.id} is listed twice")
        if (spec.variant, spec.expected_result) not in (
            ("vulnerable", "REPRODUCED_LOCALLY"),
            ("safe", "NOT_REPRODUCED"),
        ) or not spec.id.endswith(spec.variant):
            raise _bad(f"{spec.id}: variant, name and expected result do not agree")
        files: dict[str, str] = {}
        for item in spec.files:
            data = (root / item.source).read_bytes()
            if len(data) > _MAX_FILE_BYTES or hashlib.sha256(data).hexdigest() != item.sha256:
                raise _bad(f"{item.source} does not match its recorded SHA-256")
            files[item.path] = data.decode("utf-8")
        if TEST_PATH not in files or len(files) != len(spec.files):
            raise _bad(f"{spec.id} needs {TEST_PATH} and distinct paths")
        digest = hashlib.sha256("".join(f"{f.path}\0{f.sha256}\n" for f in spec.files).encode()).digest()
        project = fixture_project(files, manifest.compiler_version, manifest.evm_version)
        loaded[spec.id] = LoadedFixture(spec, project, digest)
    return loaded
