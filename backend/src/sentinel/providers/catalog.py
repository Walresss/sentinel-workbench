"""Provider catalog: ``config/providers.yaml`` loaded, validated and synced into ``provider_config``.

The file holds secret *reference names* only. A provider removed from the file is disabled in the database (its
rows stay for provenance: observations and raw responses reference it).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy.orm import Session

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.repositories import ChainRepository, ProviderRepository
from sentinel.secrets import validate_ref

Capability = Literal[
    "chain_metadata",
    "protocol_seed",
    "protocol_metadata",
    "onchain_logs",
    "rpc",
    "contract_metadata",
    "source_code",
    "ipfs_content",
    "repository_source",
    "model_inference",
    "asset_metadata",
]
Adapter = Literal[
    "ethereum_lists_chains",
    "sentinel_seeds",
    "operator_input",
    "jsonrpc",
    "defillama",
    "sourcify",
    "manual_upload",
    "anthropic",
    "etherscan",
    "coingecko",
    "defillama_adapters",
    "not_implemented",
]
_URL_SECRET_ADAPTERS = {"jsonrpc"}


class ProviderSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    adapter: Adapter
    capabilities: list[Capability] = Field(min_length=1)
    component_id: str = Field(min_length=3, max_length=120)
    chain_id: int | None = Field(default=None, gt=0)
    enabled: bool = False
    base_url: str | None = None  # only for endpoints without credentials in the URL (e.g. a local node)
    url_secret_ref: str | None = None  # an address with its credentials, or the API key of `anthropic` and `etherscan`
    secret_refs: list[str] = Field(default_factory=list)
    rate_limit_per_sec: float = Field(default=1.0, gt=0, le=1000)
    daily_quota: int | None = Field(default=None, gt=0)
    timeout_ms: int = Field(default=30_000, ge=1000, le=120_000)
    max_response_bytes: int = Field(default=10 * 1024 * 1024, ge=1024, le=64 * 1024 * 1024)
    retention_class: Literal["permanent", "limited", "no_store"] = "limited"
    retention_hours: int | None = Field(default=None, gt=0)
    priority: int = Field(default=100, ge=0, le=1000)
    options: dict[str, Any] = Field(default_factory=dict)

    @field_validator("url_secret_ref")
    @classmethod
    def _ref(cls, value: str | None) -> str | None:
        return validate_ref(value) if value is not None else None

    @field_validator("secret_refs")
    @classmethod
    def _refs(cls, value: list[str]) -> list[str]:
        return [validate_ref(v) for v in value]

    @field_validator("base_url")
    @classmethod
    def _base_url(cls, value: str | None) -> str | None:
        if value is not None and (not value.startswith(("http://", "https://")) or "@" in value or "?" in value):
            raise ValueError("base_url must be http(s), without credentials or query parameters")
        return value


@dataclass(frozen=True)
class ProviderCatalog:
    revision: str
    providers: list[ProviderSpec]

    def get(self, provider_id: str) -> ProviderSpec | None:
        return next((p for p in self.providers if p.id == provider_id), None)


def load_provider_catalog(path: Path) -> ProviderCatalog:
    raw = path.read_bytes()
    data = yaml.safe_load(raw)
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise SentinelError(ErrorClass.INVALID_INPUT, "providers.yaml: schema_version 1 required")
    try:
        providers = [ProviderSpec.model_validate(p) for p in data.get("providers") or []]
    except ValidationError as exc:
        first = exc.errors()[0]
        raise SentinelError(
            ErrorClass.INVALID_INPUT, f"providers.yaml: {'.'.join(map(str, first['loc']))}: {first['msg']}"
        ) from None
    ids = [p.id for p in providers]
    if len(ids) != len(set(ids)):
        raise SentinelError(ErrorClass.INVALID_INPUT, "providers.yaml: duplicate provider ids")
    for p in providers:
        if p.adapter in _URL_SECRET_ADAPTERS and p.chain_id is None:
            raise SentinelError(ErrorClass.INVALID_INPUT, f"providers.yaml: {p.id}: jsonrpc providers need chain_id")
        if p.adapter in _URL_SECRET_ADAPTERS and not (p.url_secret_ref or p.base_url):
            raise SentinelError(ErrorClass.INVALID_INPUT, f"providers.yaml: {p.id}: needs url_secret_ref or base_url")
    return ProviderCatalog(revision=hashlib.sha256(raw).hexdigest()[:16], providers=providers)


@dataclass(frozen=True)
class ProviderSyncReport:
    revision: str
    upserted: int
    disabled_ids: tuple[str, ...]


def sync_providers(session: Session, catalog: ProviderCatalog) -> ProviderSyncReport:
    """Upsert every provider row; disable rows no longer in the file. Chain FKs must exist (import chains first)."""
    repo = ProviderRepository(session)
    chains = ChainRepository(session)
    missing = sorted(
        {p.chain_id for p in catalog.providers if p.chain_id is not None and chains.get(p.chain_id) is None}
    )
    if missing:
        raise SentinelError(
            ErrorClass.NOT_CONFIGURED,
            f"chains {missing} are not imported yet: run `python -m sentinel.cli chains-import`",
        )
    now = datetime.now(UTC)
    for p in catalog.providers:
        repo.upsert(
            {
                "id": p.id,
                "adapter": p.adapter,
                "capabilities": list(p.capabilities),
                "chain_id": p.chain_id,
                "component_id": p.component_id,
                "enabled": p.enabled,
                "base_url": p.base_url,
                "url_secret_ref": p.url_secret_ref,
                "secret_refs": p.secret_refs,
                "rate_limit_per_sec": p.rate_limit_per_sec,
                "daily_quota": p.daily_quota,
                "timeout_ms": p.timeout_ms,
                "max_response_bytes": p.max_response_bytes,
                "retention_class": p.retention_class,
                "retention_hours": p.retention_hours,
                "priority": p.priority,
                "options": p.options,
                "updated_at": now,
            }
        )
    stale = tuple(sorted(repo.ids() - {p.id for p in catalog.providers}))
    for provider_id in stale:
        row = repo.get(provider_id)
        if row is not None:
            row.enabled = False
    session.flush()
    return ProviderSyncReport(catalog.revision, len(catalog.providers), stale)
