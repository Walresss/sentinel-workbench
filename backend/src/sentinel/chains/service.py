"""Chain registry use cases: import pinned metadata, list/describe chains with their real discovery status,
enable/disable (admin, audited)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import yaml
from sqlalchemy.orm import Session

from sentinel.audit import service as audit
from sentinel.chains.ethereum_lists import COMPONENT_ID, EthereumListsChainsProvider
from sentinel.compliance.policy import PolicyEngine, UsageMode
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import Chain, IndexerCursor
from sentinel.db.repositories import ChainRepository, IndexerRepository, ProviderRepository
from sentinel.providers.status import ProviderState, ProviderStatus, ProviderStatusService
from sentinel.secrets import SecretProvider

ONCHAIN_CAPABILITIES = ("onchain_logs", "rpc")


@dataclass(frozen=True)
class ImportReport:
    revision: str
    inserted: list[int]
    refreshed: list[int]
    enabled_on_insert: list[int]


@dataclass(frozen=True)
class ChainView:
    chain: Chain
    providers: list[ProviderState]
    data_availability: str  # READY | NOT_CONFIGURED | BLOCKED | DEGRADED | NO_PROVIDER
    onchain_access: str  # what on-chain access is possible in the configured usage mode (ADR-036)
    discovery_status: str  # DISABLED | SEED_ONLY | READY | INDEXING | ERROR | DEGRADED
    last_indexed_at: datetime | None
    cursors: list[IndexerCursor] = field(default_factory=list)


def _initial_enabled(path: Path) -> set[int]:
    if not path.is_file():
        return set()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    values = data.get("enabled") or []
    if data.get("schema_version") != 1 or not all(isinstance(v, int) and v > 0 for v in values):
        raise SentinelError(ErrorClass.INVALID_INPUT, "chains/enabled.yaml: schema_version 1 and integer chain ids")
    return set(values)


class ChainService:
    def __init__(self, session: Session) -> None:
        self._s = session
        self._chains = ChainRepository(session)

    def import_chains(
        self,
        data_dir: Path,
        enabled_path: Path,
        *,
        usage_mode: UsageMode,
        actor_id: uuid.UUID | None,
    ) -> ImportReport:
        PolicyEngine(self._s).require(COMPONENT_ID, usage_mode, "store", actor_id=actor_id)
        dataset = EthereumListsChainsProvider(data_dir).load()
        initial = _initial_enabled(enabled_path)
        now = datetime.now(UTC)
        inserted: list[int] = []
        refreshed: list[int] = []
        for rec in dataset.records:
            was_inserted = self._chains.upsert_metadata(
                {
                    "id": rec.chain_id,
                    "name": rec.name,
                    "short_name": rec.short_name,
                    "chain_label": rec.chain_label,
                    "native_currency_name": rec.native_currency_name,
                    "native_currency_symbol": rec.native_currency_symbol,
                    "native_currency_decimals": rec.native_currency_decimals,
                    "is_testnet": rec.is_testnet,
                    "enabled": rec.chain_id in initial,
                    "capabilities": rec.capabilities,
                    "extras": rec.extras,
                    "source_component_id": COMPONENT_ID,
                    "source_revision": dataset.revision,
                    "metadata_synced_at": now,
                    "updated_at": now,
                }
            )
            (inserted if was_inserted else refreshed).append(rec.chain_id)
        report = ImportReport(dataset.revision, inserted, refreshed, sorted(set(inserted) & initial))
        audit.record(
            self._s,
            actor_type="user" if actor_id else "system",
            actor_id=actor_id,
            action="chains.imported",
            object_type="chain_registry",
            object_id=dataset.revision,
            details={"inserted": len(inserted), "refreshed": len(refreshed), "enabled": report.enabled_on_insert},
        )
        self._s.flush()
        return report

    def search(self, *, enabled: bool | None = None, testnet: bool | None = None) -> list[Chain]:
        return self._chains.search(enabled=enabled, testnet=testnet)

    def get(self, chain_id: int) -> Chain:
        chain = self._chains.get(chain_id)
        if chain is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "chain not found")
        return chain

    def set_enabled(self, chain_id: int, enabled: bool, *, by: uuid.UUID, reason: str) -> Chain:
        chain = self.get(chain_id)
        if chain.enabled != enabled:
            chain.enabled = enabled
            chain.updated_at = datetime.now(UTC)
            audit.record(
                self._s,
                actor_type="user",
                actor_id=by,
                action="chain.enabled" if enabled else "chain.disabled",
                object_type="chain",
                object_id=str(chain_id),
                details={"reason": reason[:500]},
            )
        return chain

    def describe(self, chain: Chain, secrets: SecretProvider, usage_mode: UsageMode) -> ChainView:
        status_service = ProviderStatusService(self._s, secrets)
        states = [
            s for s in status_service.all_states(usage_mode, chain_id=chain.id) if s.capability in ONCHAIN_CAPABILITIES
        ]
        cursors = IndexerRepository(self._s).cursors(chain.id)
        statuses = {s.status for s in states}
        if ProviderStatus.READY in statuses:
            availability = "READY"
        elif ProviderStatus.DEGRADED in statuses:
            availability = "DEGRADED"
        elif ProviderStatus.NOT_CONFIGURED in statuses:
            availability = "NOT_CONFIGURED"
        elif states:
            availability = "BLOCKED"
        else:
            availability = "NO_PROVIDER"
        rpc_ready = [
            s.provider_id
            for s in (
                status_service.state(row, "rpc", usage_mode)
                for row in ProviderRepository(self._s).search(chain_id=chain.id)
                if "rpc" in row.capabilities
            )
            if s.ready
        ]
        access = (
            f"ALLOWED ({usage_mode}) via {', '.join(rpc_ready)}"
            if rpc_ready
            else f"NO_ONCHAIN_ACCESS ({usage_mode}): no RPC provider is policy-cleared and configured for this chain"
        )
        if not chain.enabled:
            discovery = "DISABLED"
        elif any(c.status == "error" for c in cursors):
            discovery = "ERROR"
        elif availability == "DEGRADED":
            discovery = "DEGRADED"
        elif availability != "READY":
            discovery = "SEED_ONLY"
        elif cursors:
            discovery = "INDEXING"
        else:
            discovery = "READY"
        last_indexed = max((c.last_run_at for c in cursors if c.last_run_at), default=None)
        return ChainView(chain, states, availability, access, discovery, last_indexed, cursors)
