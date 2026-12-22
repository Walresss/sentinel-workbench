"""``SentinelSeedProvider``: the project-authored, version-controlled protocol seed database (method D1).

Every seed entry must cite evidence (URL + check date). Addresses are validated (EIP-55 for mixed case), event
signatures and getters are canonicalised and turned into topics/selectors here, so indexers never build them from
untrusted input. The revision is a hash of all seed files, recorded on every observation.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import Address, canonical_signature, event_topic, parse_address, selector

COMPONENT_ID = "data:sentinel-protocol-seeds"
PROVIDER_ID = "sentinel_seeds"
_MAX_SEED_BYTES = 512 * 1024
EvidenceKind = Literal["official_docs", "official_registry", "seed"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SeedEvidence(_Strict):
    kind: EvidenceKind
    url: str = Field(pattern=r"^https://[^\s]{3,500}$")
    checked_at: date
    note: str = Field(default="", max_length=300)


class SeedProtocol(_Strict):
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    name: str = Field(min_length=1, max_length=120)
    category: str | None = Field(default=None, max_length=60)
    website_url: str | None = Field(default=None, pattern=r"^https://[^\s]{3,300}$")
    docs_url: str | None = Field(default=None, pattern=r"^https://[^\s]{3,300}$")
    tier: int = Field(default=3, ge=1, le=5)


class _Addressed(_Strict):
    address: str
    evidence: list[str] = Field(min_length=1)

    @field_validator("address")
    @classmethod
    def _valid(cls, value: str) -> str:
        parse_address(value)
        return value

    @property
    def raw(self) -> Address:
        return parse_address(self.address)


class SeedContract(_Addressed):
    role: str = Field(pattern=r"^[a-z0-9_]{2,60}$")


class ChildLocation(_Strict):
    in_: Literal["data", "topic"] = Field(alias="in")
    word: int = Field(ge=0, le=15)


class SeedFactory(_Addressed):
    event: str
    child: ChildLocation
    child_role: str = Field(pattern=r"^[a-z0-9_]{2,60}$")

    @field_validator("event")
    @classmethod
    def _sig(cls, value: str) -> str:
        return canonical_signature(value)

    @property
    def topic0(self) -> bytes:
        return event_topic(self.event)


class SeedRegistry(_Addressed):
    getter: str
    returns: Literal["address", "address[]"]
    child_role: str = Field(pattern=r"^[a-z0-9_]{2,60}$")

    @field_validator("getter")
    @classmethod
    def _sig(cls, value: str) -> str:
        sig = canonical_signature(value)
        if not sig.endswith("()"):
            raise ValueError("registry getters must take no arguments")
        return sig

    @property
    def selector(self) -> bytes:
        return selector(self.getter)


class SeedDeployer(_Addressed):
    child_role: str = Field(default="deployed_contract", pattern=r"^[a-z0-9_]{2,60}$")


class SeedDeployment(_Strict):
    chain_id: int = Field(gt=0)
    contracts: list[SeedContract] = Field(default_factory=list)
    factories: list[SeedFactory] = Field(default_factory=list)
    registries: list[SeedRegistry] = Field(default_factory=list)
    deployers: list[SeedDeployer] = Field(default_factory=list)


class SeedFile(_Strict):
    schema_version: Literal[1]
    protocol: SeedProtocol
    evidence: dict[str, SeedEvidence] = Field(min_length=1)
    deployments: list[SeedDeployment] = Field(min_length=1)

    @model_validator(mode="after")
    def _refs(self) -> SeedFile:
        for dep in self.deployments:
            for item in [*dep.contracts, *dep.factories, *dep.registries, *dep.deployers]:
                unknown = set(item.evidence) - set(self.evidence)
                if unknown:
                    raise ValueError(f"unknown evidence keys {sorted(unknown)} for {item.address}")
        chains = [d.chain_id for d in self.deployments]
        if len(chains) != len(set(chains)):
            raise ValueError("duplicate chain_id in deployments")
        return self


@dataclass(frozen=True)
class LoadedSeed:
    path: str  # repository-relative file name, recorded as evidence
    file: SeedFile


@dataclass(frozen=True)
class SeedSet:
    revision: str
    seeds: list[LoadedSeed]

    def for_protocols(self, slugs: list[str] | None) -> list[LoadedSeed]:
        if not slugs:
            return list(self.seeds)
        return [s for s in self.seeds if s.file.protocol.slug in set(slugs)]

    def view_selectors(self) -> frozenset[bytes]:
        """Selectors declared view-only in the seeds: the only ones the RPC client accepts for eth_call."""
        return frozenset(r.selector for s in self.seeds for d in s.file.deployments for r in d.registries)


def load_seeds(directory: Path) -> SeedSet:
    if not directory.is_dir():
        raise SentinelError(ErrorClass.NOT_CONFIGURED, f"seed directory not found: {directory.name}")
    digest = hashlib.sha256()
    seeds: list[LoadedSeed] = []
    slugs: set[str] = set()
    for path in sorted(directory.glob("*.yaml")):
        raw = path.read_bytes()
        if len(raw) > _MAX_SEED_BYTES:
            raise SentinelError(ErrorClass.INVALID_INPUT, f"{path.name}: larger than {_MAX_SEED_BYTES} bytes")
        digest.update(path.name.encode() + b"\0" + raw + b"\0")
        try:
            seed = SeedFile.model_validate(yaml.safe_load(raw))
        except ValidationError as exc:
            first = exc.errors()[0]
            raise SentinelError(
                ErrorClass.INVALID_INPUT, f"{path.name}: {'.'.join(map(str, first['loc']))}: {first['msg']}"
            ) from None
        except SentinelError as exc:
            raise SentinelError(ErrorClass.INVALID_INPUT, f"{path.name}: {exc.safe_message}") from None
        if seed.protocol.slug in slugs:
            raise SentinelError(ErrorClass.INVALID_INPUT, f"{path.name}: duplicate protocol slug {seed.protocol.slug}")
        slugs.add(seed.protocol.slug)
        seeds.append(LoadedSeed(path=f"config/discovery/seeds/{path.name}", file=seed))
    if not seeds:
        raise SentinelError(ErrorClass.NOT_CONFIGURED, "no seed files found")
    return SeedSet(revision=digest.hexdigest()[:16], seeds=seeds)
