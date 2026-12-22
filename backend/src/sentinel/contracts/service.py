"""Contract intelligence service.

- Identity: ``(chain_id, 20-byte address)``; chain must be in the registry; EIP-55 checked on input.
- Sources: immutable, content-addressed snapshots (SourceStore semantics). A new bundle supersedes the previous
  snapshot (file-level diff artifact + ``source_change`` evidence); an identical bundle is deduplicated.
- Acquisition chain: permitted ``source_code`` providers in priority order; blocked providers are listed with their
  status, never silently skipped. Third-party source additionally needs ``data:third-party-verified-source``.
- On-chain inspection (needs a READY RPC provider): code hash, CBOR compiler metadata, EIP-1167, EIP-1967
  implementation/admin/beacon slots, EIP-1822 slot, beacon ``implementation()``; relations only from evidence;
  a changed code hash marks the source STALE, a changed or ended relation is kept as history (change detection).
- Readiness: a deterministic summary of whether source-level analysis could start (external analyzers additionally
  need the isolated execution tier, ADR-034).
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from sentinel.audit import service as audit
from sentinel.compliance.policy import PolicyEngine, UsageMode
from sentinel.contracts.abi import parse_abi
from sentinel.contracts.bytecode import (
    BEACON_IMPLEMENTATION_SELECTOR,
    EIP1822_PROXIABLE_SLOT,
    EIP1967_ADMIN_SLOT,
    EIP1967_BEACON_SLOT,
    EIP1967_IMPLEMENTATION_SLOT,
    cbor_metadata,
    minimal_proxy_target,
    slot_address,
)
from sentinel.contracts.sources import (
    MAX_FILE_BYTES,
    SourceBundle,
    build_bundle,
    declared_licenses,
    declares_contract,
    dependency_graph,
    file_diff,
)
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import Address, keccak256, parse_address, to_checksum
from sentinel.db.models import (
    Contract,
    ContractEvidence,
    ContractRelation,
    ProviderConfig,
    SourceAcquisition,
    SourceFile,
    SourceSnapshot,
)
from sentinel.db.repositories import (
    CandidateRow,
    ChainRepository,
    ContractRepository,
    DiscoveryRepository,
    Page,
    ProviderRepository,
)
from sentinel.discovery.service import DiscoveryService, Provenance
from sentinel.providers.defillama import GetTransport
from sentinel.providers.etherscan import EtherscanClient, open_etherscan, public_url
from sentinel.providers.evm import EvmRpc
from sentinel.providers.jsonrpc import DbAccounting
from sentinel.providers.sourcify import SourcifyClient, VerifiedContract
from sentinel.providers.status import ProviderStatusService
from sentinel.secrets import SecretProvider

MANUAL_COMPONENT = "data:customer-supplied-source"
MANUAL_PROVIDER = "manual_source_upload"
OPERATOR_COMPONENT = "data:operator-discovery-input"
THIRD_PARTY_SOURCE = "data:third-party-verified-source"
CONTRACTS_COMPONENT = "internal:contract-intelligence"
_TEXT = "text/plain; charset=utf-8"
_UNAVAILABLE = (ErrorClass.TRANSIENT, ErrorClass.RATE_LIMITED, ErrorClass.BUDGET_EXHAUSTED, ErrorClass.AUTH_FAILED)


@dataclass(frozen=True)
class SnapshotResult:
    snapshot: SourceSnapshot
    created: bool
    is_latest: bool = True


@dataclass
class InspectionResult:
    contract_id: uuid.UUID
    block_number: int
    code_present: bool
    code_changed: bool = False
    proxy: bool = False
    evidence_ids: list[uuid.UUID] = field(default_factory=list)
    relations_changed: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class _Target:
    """A relation target and how to record its evidence (only called when the relation is new)."""

    address: bytes
    evidence: Callable[[], ContractEvidence]


_TARGET_KIND = {"implementation": "implementation", "minimal_proxy_target": "implementation", "beacon": "beacon"}


def _hex(value: bytes | None) -> str | None:
    return "0x" + value.hex() if value is not None else None


def _plain(value: Any) -> str | None:
    """A short printable rendering of an untrusted provider string."""
    return "".join(c for c in value if c.isprintable())[:60] if isinstance(value, str) else None


def _addresses(value: Any) -> list[str]:
    """Valid addresses out of a provider's implementation list (``[{"address": "0x..."}]`` or plain strings)."""
    out: list[str] = []
    for item in value[:50] if isinstance(value, list) else []:
        raw = item.get("address") if isinstance(item, dict) else item
        try:
            out.append(to_checksum(parse_address(raw if isinstance(raw, str) else "")))
        except SentinelError:
            continue
    return out


def _compiler_mismatch(hint: str | None, declared: str | None) -> str | None:
    """On-chain metadata (``solc x.y.z``) that contradicts the compiler version stated for the source."""
    if not hint or not hint.startswith("solc ") or not declared:
        return None
    onchain, stated = hint.removeprefix("solc "), re.match(r"v?(\d+\.\d+\.\d+)", declared)
    if stated is None or not re.fullmatch(r"\d+\.\d+\.\d+", onchain) or stated.group(1) == onchain:
        return None
    return f"compiler mismatch: on-chain metadata says solc {onchain}, the source snapshot says {stated.group(1)}"


def check_interval(priority: int) -> timedelta:
    """Change-check cadence by monitor priority (lower = more important)."""
    if priority < 50:
        return timedelta(hours=1)
    if priority < 100:
        return timedelta(hours=6)
    return timedelta(days=1)


class ContractService:
    def __init__(self, session: Session, artifacts: FilesystemArtifactStore) -> None:
        self._s = session
        self._artifacts = artifacts
        self._repo = ContractRepository(session)
        self._discovery = DiscoveryRepository(session)

    # --- identity ---------------------------------------------------------------------------------------------
    def get(self, contract_id: uuid.UUID) -> Contract:
        contract = self._repo.get(contract_id)
        if contract is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "contract not found")
        return contract

    def by_address(self, chain_id: int, address: str) -> Contract:
        contract = self._repo.at(chain_id, parse_address(address))
        if contract is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "contract not registered")
        return contract

    def register(
        self, chain_id: int, address: str, *, usage_mode: UsageMode, by: uuid.UUID | None, note: str = ""
    ) -> tuple[Contract, bool]:
        raw = parse_address(address)
        if raw == b"\x00" * 20:
            raise SentinelError(ErrorClass.INVALID_INPUT, "the zero address is not a contract")
        if ChainRepository(self._s).get(chain_id) is None:
            raise SentinelError(ErrorClass.NOT_FOUND, f"chain {chain_id} is not in the chain registry")
        PolicyEngine(self._s).require(OPERATOR_COMPONENT, usage_mode, "store", actor_type="user", actor_id=by)
        contract, created = self._repo.insert_if_absent(chain_id, raw)
        if created:
            audit.record(
                self._s,
                actor_type="user" if by else "system",
                actor_id=by,
                action="contract.registered",
                object_type="contract",
                object_id=str(contract.id),
                details={"chain_id": chain_id, "address": to_checksum(raw), "note": note[:500]},
            )
        self.assess(contract)
        return contract, created

    # --- source snapshots ---------------------------------------------------------------------------------------
    def store_snapshot(
        self,
        contract: Contract,
        bundle: SourceBundle,
        abi: Any,
        *,
        match_type: str,
        origin: str,
        component_id: str,
        provider_id: str | None,
        usage_mode: UsageMode,
        retrieval_url: str | None = None,
        attestation: str | None = None,
        by: uuid.UUID | None = None,
        job_id: uuid.UUID | None = None,
        evidence_class: str = "operator_assertion",
    ) -> SnapshotResult:
        bundle_sha = bundle.bundle_sha256()
        existing = self._repo.snapshot_by_bundle(contract.id, bundle_sha)
        verified = contract.verification_status in ("VERIFIED_EXACT", "VERIFIED_PARTIAL")
        promote = not (match_type == "manual_upload" and verified and contract.analysis_readiness != "STALE_SOURCE")
        if existing is not None:
            if promote and contract.latest_snapshot_id not in (None, existing.id):
                self._source_change(contract, contract.latest_snapshot_id, existing.id, None, usage_mode, job_id)
                contract.latest_snapshot_id = existing.id
            return SnapshotResult(existing, False, promote)
        graph = dependency_graph(bundle)
        abi_id: uuid.UUID | None = None
        abi_count: int | None = None
        if abi is not None:
            normalized, summary = parse_abi(abi)
            payload = json.dumps(normalized, sort_keys=True).encode()
            abi_id = self._artifacts.put(self._s, payload, "application/json", max_bytes=2 * 1024 * 1024).id
            abi_count = len(summary.items)
        previous = self._repo.snapshot(contract.latest_snapshot_id) if contract.latest_snapshot_id and promote else None
        diff_id: uuid.UUID | None = None
        diff: dict[str, Any] | None = None
        if previous is not None:
            old_hashes = {f.path: f.sha256 for f in self._repo.files_of(previous.id)}
            diff = file_diff(old_hashes, dict(bundle.file_sha256))
            diff_doc = {"from_snapshot": str(previous.id), "to_bundle_sha256": bundle_sha.hex(), **diff}
            diff_payload = json.dumps(diff_doc, sort_keys=True).encode()
            diff_id = self._artifacts.put(self._s, diff_payload, "application/json", max_bytes=4 * 1024 * 1024).id
        snapshot = self._repo.add_snapshot(
            {
                "contract_id": contract.id,
                "match_type": match_type,
                "verification_origin": origin,
                "language": bundle.language,
                "compiler_version": bundle.compiler_version,
                "compiler_settings": bundle.settings,
                "contract_name": bundle.contract_name,
                "fully_qualified_name": bundle.fully_qualified_name,
                "abi_artifact_id": abi_id,
                "abi_entry_count": abi_count,
                "bundle_sha256": bundle_sha,
                "file_count": len(bundle.files),
                "total_bytes": bundle.total_bytes,
                "dependency_graph": graph,
                "declared_licenses": declared_licenses(graph),
                "diff_artifact_id": diff_id,
                "supersedes_snapshot_id": previous.id if previous else None,
                "source_component_id": component_id,
                "provider_id": provider_id,
                "usage_mode": usage_mode,
                "retrieval_url": retrieval_url,
                "attestation": attestation,
                "uploaded_by": by,
                "job_id": job_id,
            }
        )
        for f in bundle.files:
            ref = self._artifacts.put(self._s, f.content, _TEXT, max_bytes=MAX_FILE_BYTES)
            self._repo.add_file(
                {
                    "snapshot_id": snapshot.id,
                    "path": f.path,
                    "artifact_id": ref.id,
                    "sha256": bundle.file_sha256[f.path],
                    "size_bytes": len(f.content),
                    "spdx_license_id": graph["files"][f.path]["spdx"],
                }
            )
        self._sync_libraries(
            contract, graph["linked_libraries"], component_id, provider_id, usage_mode, job_id, evidence_class, promote
        )
        if promote:
            if previous is not None:
                self._source_change(contract, previous.id, snapshot.id, diff, usage_mode, job_id)
            contract.latest_snapshot_id = snapshot.id
        if bundle.compiler_version and not contract.compiler_hint:
            contract.compiler_hint = f"{bundle.language} {bundle.compiler_version}"[:80]
        contract.updated_at = datetime.now(UTC)
        self._s.flush()
        self.assess(contract)
        return SnapshotResult(snapshot, True, promote)

    def _source_change(
        self,
        contract: Contract,
        old_id: uuid.UUID | None,
        new_id: uuid.UUID,
        diff: dict[str, Any] | None,
        usage_mode: UsageMode,
        job_id: uuid.UUID | None,
    ) -> None:
        counts = {k: len(diff[k]) for k in ("added", "removed", "modified")} if diff is not None else {}
        self._evidence(
            contract,
            "source_change",
            "sentinel_analysis",
            component_id=CONTRACTS_COMPONENT,
            provider_id=None,
            usage_mode=usage_mode,
            job_id=job_id,
            detail={"from_snapshot": str(old_id), "to_snapshot": str(new_id), **counts},
        )

    def upload_source(
        self,
        contract_id: uuid.UUID,
        bundle: SourceBundle,
        abi: Any,
        *,
        attestation: str,
        usage_mode: UsageMode,
        by: uuid.UUID,
    ) -> SnapshotResult:
        contract = self.get(contract_id)
        if len(attestation.strip()) < 10:
            raise SentinelError(
                ErrorClass.INVALID_INPUT, "an attestation of the right to use this source is required (registry)"
            )
        PolicyEngine(self._s).require(MANUAL_COMPONENT, usage_mode, "store", actor_type="user", actor_id=by)
        result = self.store_snapshot(
            contract,
            bundle,
            abi,
            match_type="manual_upload",
            origin="manual_attested",
            component_id=MANUAL_COMPONENT,
            provider_id=MANUAL_PROVIDER,
            usage_mode=usage_mode,
            attestation=attestation.strip()[:1000],
            by=by,
        )
        if result.is_latest:  # a current provider-verified snapshot keeps its status; see store_snapshot
            contract.verification_status, contract.verification_origin = "MANUAL_SOURCE", "manual_attested"
        self.assess(contract)
        audit.record(
            self._s,
            actor_type="user",
            actor_id=by,
            action="contract.source_uploaded",
            object_type="contract",
            object_id=str(contract.id),
            details={
                "snapshot_id": str(result.snapshot.id),
                "created": result.created,
                "bundle_sha256": result.snapshot.bundle_sha256.hex(),
                "files": result.snapshot.file_count,
            },
        )
        return result

    def _sync_libraries(
        self,
        contract: Contract,
        linked: dict[str, str],
        component_id: str,
        provider_id: str | None,
        usage_mode: UsageMode,
        job_id: uuid.UUID | None,
        evidence_class: str,
        current: bool,
    ) -> None:
        """``library_link`` relations from compiler settings of the latest snapshot."""
        if not current:
            return
        targets: list[_Target] = []
        for library, raw_address in linked.items():
            try:
                address = parse_address(raw_address if raw_address.startswith("0x") else "0x" + raw_address)
            except SentinelError:
                continue  # unparsable link reference: kept only in the dependency graph

            def evidence(address: bytes = address, library: str = library) -> ContractEvidence:
                return self._evidence(
                    contract,
                    "provider_metadata",
                    evidence_class,
                    component_id=component_id,
                    provider_id=provider_id,
                    usage_mode=usage_mode,
                    job_id=job_id,
                    decoded_address=address,
                    detail={"claim": "linked library from compiler settings", "library": library[:200]},
                )

            targets.append(_Target(address, evidence))
        self._sync_relation(contract, "library_link", targets, confidence="medium", block=None)

    # --- acquisition chain --------------------------------------------------------------------------------------
    def acquire(
        self,
        contract_id: uuid.UUID,
        *,
        factory: sessionmaker[Session],
        settings: Settings,
        secrets: SecretProvider,
        usage_mode: UsageMode,
        by: uuid.UUID | None = None,
        job_id: uuid.UUID | None = None,
        transport: GetTransport | None = None,
    ) -> SourceAcquisition:
        contract = self.get(contract_id)
        started = datetime.now(UTC)
        attempts: list[dict[str, Any]] = []
        snapshot: SnapshotResult | None = None
        permitted, blocked = self.source_channels(contract.chain_id, secrets, usage_mode)
        for row in permitted:
            try:
                client = self._source_client(row, factory, settings, secrets, usage_mode, transport)
                found = client.lookup(contract.chain_id, contract.address)
            except SentinelError as exc:
                outcome = "PROVIDER_UNAVAILABLE" if exc.error_class in _UNAVAILABLE else "ERROR"
                reason = f"{exc.error_class.value}: {exc.safe_message}"
                attempts.append({"provider_id": row.id, "outcome": outcome, "reason": reason})
                continue
            if found is None or found.match is None:
                reason = "no verified source for this address at the provider"
                attempts.append({"provider_id": row.id, "outcome": "UNVERIFIED", "reason": reason})
                continue
            try:
                snapshot = self._store_provider_result(contract, row, found, usage_mode, job_id)
            except SentinelError as exc:  # raised by validation, before anything was written
                reason = f"unusable provider data: {exc.safe_message}"
                attempts.append({"provider_id": row.id, "outcome": "ERROR", "reason": reason})
                continue
            outcome = "ACQUIRED" if snapshot.created else "DUPLICATE"
            attempts.append({"provider_id": row.id, "outcome": outcome, "reason": found.match})
            break
        outcome = self._outcome(snapshot, attempts)
        if outcome not in ("ACQUIRED", "DUPLICATE") and contract.latest_snapshot_id is None:
            contract.verification_status = outcome  # UNVERIFIED | PROVIDER_UNAVAILABLE | BLOCKED_BY_POLICY
        record = self._repo.add_acquisition(
            {
                "contract_id": contract.id,
                "outcome": outcome,
                "snapshot_id": snapshot.snapshot.id if snapshot else None,
                "attempts": attempts,
                "blocked_providers": blocked,
                "requested_by": by,
                "job_id": job_id,
                "started_at": started,
                "finished_at": datetime.now(UTC),
            }
        )
        self.assess(contract)
        audit.record(
            self._s,
            actor_type="user" if by else "worker",
            actor_id=by,
            action="contract.acquisition",
            object_type="contract",
            object_id=str(contract.id),
            details={"outcome": outcome, "attempts": len(attempts), "blocked": len(blocked)},
        )
        return record

    def source_channels(
        self, chain_id: int, secrets: SecretProvider, usage_mode: UsageMode
    ) -> tuple[list[ProviderConfig], list[dict[str, Any]]]:
        """(providers that may be asked for source on this chain, in order; the others with the reason why not)."""
        status_service = ProviderStatusService(self._s, secrets)
        content = PolicyEngine(self._s).evaluate(THIRD_PARTY_SOURCE, usage_mode, "store")
        permitted: list[ProviderConfig] = []
        blocked: list[dict[str, Any]] = []
        for row in sorted(ProviderRepository(self._s).search(), key=lambda r: (r.priority, r.id)):
            if "source_code" not in row.capabilities or row.adapter == "manual_upload":
                continue
            if row.chain_id not in (None, chain_id):
                continue
            state = status_service.state(row, "source_code", usage_mode)
            if not state.ready:
                blocked.append({"provider_id": row.id, "status": state.status.value, "reason": state.reason})
            elif not content.allowed:
                reason = f"{THIRD_PARTY_SOURCE}: {content.reason}"
                blocked.append({"provider_id": row.id, "status": "BLOCKED_TERMS_UNVERIFIED", "reason": reason})
            elif row.adapter not in ("sourcify", "etherscan"):
                blocked.append({"provider_id": row.id, "status": "NOT_IMPLEMENTED", "reason": "no adapter"})
            else:
                permitted.append(row)
        return permitted, blocked

    def _source_client(
        self,
        row: ProviderConfig,
        factory: sessionmaker[Session],
        settings: Settings,
        secrets: SecretProvider,
        usage_mode: UsageMode,
        transport: GetTransport | None,
    ) -> SourcifyClient | EtherscanClient:
        if row.adapter == "etherscan":
            return open_etherscan(
                self._s, factory, row, settings=settings, secrets=secrets, usage_mode=usage_mode, max_calls=3,
                transport=transport,
            )  # fmt: skip
        return SourcifyClient(
            provider_id=row.id,
            base_url=row.base_url or "",
            accounting=DbAccounting(
                factory, component_id=row.component_id, usage_mode=usage_mode, daily_quota=row.daily_quota
            ),
            timeout_s=row.timeout_ms / 1000,
            max_response_bytes=row.max_response_bytes,
            rate_limit_per_sec=float(row.rate_limit_per_sec),
            user_agent=settings.rpc_user_agent,
            max_calls=3,
            transport=transport,
        )

    @staticmethod
    def _outcome(snapshot: SnapshotResult | None, attempts: list[dict[str, Any]]) -> str:
        if snapshot is not None:
            return "ACQUIRED" if snapshot.created else "DUPLICATE"
        outcomes = {a["outcome"] for a in attempts}
        if "UNVERIFIED" in outcomes:
            return "UNVERIFIED"
        if outcomes:
            return "PROVIDER_UNAVAILABLE"
        return "BLOCKED_BY_POLICY"

    def _store_provider_result(
        self,
        contract: Contract,
        row: ProviderConfig,
        found: VerifiedContract,
        usage_mode: UsageMode,
        job_id: uuid.UUID | None,
    ) -> SnapshotResult:
        provider_id, component_id = row.id, row.component_id
        exact = found.match == "exact_match"
        bundle = build_bundle(
            list(found.sources.items()),
            language=found.language,
            compiler_version=found.compiler_version,
            settings=found.compiler_settings,
            contract_name=found.fully_qualified_name or found.contract_name,
        )
        address = to_checksum(contract.address)
        sourcify = f"https://sourcify.dev/server/v2/contract/{contract.chain_id}/{address}"
        etherscan = row.adapter == "etherscan"
        origin = "provider_exact" if exact else "provider_verified" if etherscan else "provider_partial"
        result = self.store_snapshot(
            contract,
            bundle,
            found.abi,
            match_type="exact" if exact else "partial",
            origin=origin,
            component_id=component_id,
            provider_id=provider_id,
            usage_mode=usage_mode,
            job_id=job_id,
            evidence_class="third_party_metadata",
            retrieval_url=public_url(contract.chain_id, contract.address) if etherscan else sourcify,
        )
        contract.verification_status = "VERIFIED_EXACT" if exact else "VERIFIED_PARTIAL"
        contract.verification_origin = origin
        if found.proxy:
            implementations = found.proxy.get("implementations")
            self._evidence(
                contract,
                "provider_metadata",
                "third_party_metadata",
                component_id=component_id,
                provider_id=provider_id,
                usage_mode=usage_mode,
                job_id=job_id,
                detail={
                    "claim": "provider proxy resolution (not independently observed on-chain)",
                    "is_proxy": bool(found.proxy.get("isProxy")),
                    "proxy_type": _plain(found.proxy.get("proxyType")),
                    "implementations": _addresses(implementations),
                },
            )
        self.assess(contract)
        return result

    def claimed_implementations(self, contract_id: uuid.UUID) -> list[bytes]:
        """Where a proxy keeps its logic, as the source provider of the latest snapshot states it."""
        claims = [e for e in self._repo.evidence_of(contract_id, ["provider_metadata"]) if "is_proxy" in e.detail]
        return [bytes(parse_address(a)) for a in claims[-1].detail.get("implementations") or []][:3] if claims else []

    # --- on-chain inspection and change detection -----------------------------------------------------------------
    def inspect_onchain(
        self,
        contract_id: uuid.UUID,
        rpc: EvmRpc,
        discovery: DiscoveryService,
        *,
        component_id: str,
        provider_id: str,
        usage_mode: UsageMode,
        job_id: uuid.UUID | None = None,
    ) -> InspectionResult:
        contract = self.get(contract_id)
        block = rpc.finalized_block()
        code = rpc.get_code(contract.address, block.number)
        result = InspectionResult(contract.id, block.number, code_present=bool(code))
        now = datetime.now(UTC)

        def ev(method: str, **kw: Any) -> ContractEvidence:
            row = self._evidence(
                contract,
                method,
                "onchain_observation",
                component_id=component_id,
                provider_id=provider_id,
                usage_mode=usage_mode,
                job_id=job_id,
                block_number=block.number,
                block_hash=block.hash,
                **kw,
            )
            result.evidence_ids.append(row.id)
            return row

        previous_hash, previous_kind = contract.code_hash, contract.kind
        checked_before = contract.code_checked_block is not None
        code_hash = keccak256(code) if code else None
        if not checked_before:
            ev("code_hash_observed", raw_value=code_hash, detail={"code_size": len(code)})
        elif code_hash != previous_hash:
            hashes = {"previous": _hex(previous_hash), "current": _hex(code_hash)}
            ev("code_hash_change", raw_value=code_hash, detail=hashes)
            result.code_changed = True
        # Also feeds the discovery confidence rules (no code at the address contradicts every association).
        prov = Provenance(component_id, provider_id, usage_mode, job_id=job_id)
        discovery.record_code_check(contract, code, block.number, block.hash, prov)
        contract.next_change_check_at = now + check_interval(contract.monitor_priority)

        metadata = cbor_metadata(code)
        metadata_hash = metadata.metadata_hash if metadata else None
        if metadata is not None and (metadata_hash != contract.metadata_hash or not checked_before):
            detail = {
                "solc": metadata.solc_version,
                "ipfs_cid": metadata.ipfs_cid,
                "experimental": metadata.experimental,
            }
            ev("cbor_metadata", raw_value=metadata_hash, detail=detail)
        contract.metadata_hash = metadata_hash
        if metadata is not None and metadata.solc_version:
            contract.compiler_hint = f"solc {metadata.solc_version}"[:80]

        found = self._proxy_targets(contract, rpc, code, block.number, ev) if code else {}
        for relation in ("implementation", "minimal_proxy_target", "admin", "beacon"):
            target = found.get(relation)
            change = self._sync_relation(
                contract, relation, [target] if target else [], confidence="high", block=block.number
            )
            if change is not None:
                self._evidence(
                    contract,
                    "relation_change",
                    "sentinel_analysis",
                    component_id=CONTRACTS_COMPONENT,
                    provider_id=None,
                    usage_mode=usage_mode,
                    job_id=job_id,
                    block_number=block.number,
                    block_hash=block.hash,
                    detail={"relation": relation, **change},
                )
                result.relations_changed.append(relation)
        result.proxy = "implementation" in found or "minimal_proxy_target" in found
        if code:
            fixed_role = previous_kind in ("implementation", "beacon")
            contract.kind = "proxy" if result.proxy else (previous_kind if fixed_role else "contract")
        contract.proxy_status = "proxy" if result.proxy else "not_proxy"
        self._s.flush()
        self.assess(contract)
        return result

    def _proxy_targets(
        self, contract: Contract, rpc: EvmRpc, code: bytes, block: int, ev: Callable[..., ContractEvidence]
    ) -> dict[str, _Target]:
        """Proxy evidence at one pinned block. EIP-1967 wins over EIP-1822, which wins over a beacon's answer."""
        found: dict[str, _Target] = {}
        minimal = minimal_proxy_target(code)
        if minimal is not None:
            found["minimal_proxy_target"] = _Target(minimal, partial(ev, "eip1167_bytecode", decoded_address=minimal))
        for method, slot, relation in (
            ("eip1967_impl_slot", EIP1967_IMPLEMENTATION_SLOT, "implementation"),
            ("eip1822_slot", EIP1822_PROXIABLE_SLOT, "implementation"),
            ("eip1967_admin_slot", EIP1967_ADMIN_SLOT, "admin"),
            ("eip1967_beacon_slot", EIP1967_BEACON_SLOT, "beacon"),
        ):
            word = rpc.get_storage_at(contract.address, slot, block)
            address = slot_address(word)
            if address is not None and relation not in found:
                found[relation] = _Target(address, partial(ev, method, raw_value=word, decoded_address=address))
        if "beacon" in found and "implementation" not in found:
            beacon = found["beacon"].address
            try:
                returned = rpc.call_view(Address(beacon), BEACON_IMPLEMENTATION_SELECTOR, b"", block)
            except SentinelError as exc:
                if exc.error_class is not ErrorClass.INVALID_RESPONSE:
                    raise  # transient, rate limit or budget: let the job retry instead of recording a wrong answer
                returned = b""  # the beacon reverted: its implementation stays unknown
            implementation = slot_address(returned) if len(returned) == 32 else None
            if implementation is not None:
                detail = {"beacon": to_checksum(beacon)}
                make = partial(ev, "beacon_implementation_call", decoded_address=implementation, detail=detail)
                found["implementation"] = _Target(implementation, make)
        return found

    def mark_no_rpc(self, contract: Contract) -> None:
        if contract.proxy_status == "not_checked":
            contract.proxy_status = "unknown_no_rpc"
        self.assess(contract)

    def _sync_relation(
        self, contract: Contract, relation: str, targets: list[_Target], *, confidence: str, block: int | None
    ) -> dict[str, Any] | None:
        """Make ``targets`` the current targets of ``relation``: new ones are added with fresh evidence, targets no
        longer observed become historical, unchanged ones are left alone. Returns a change record when existing
        relations were replaced or ended, else ``None`` (first observation or no difference)."""
        now = datetime.now(UTC)
        wanted: dict[uuid.UUID, tuple[Contract, _Target]] = {}
        for item in targets:
            target, _ = self._repo.insert_if_absent(contract.chain_id, item.address)
            if target.kind == "unknown" and relation in _TARGET_KIND:
                target.kind = _TARGET_KIND[relation]
            wanted.setdefault(target.id, (target, item))
        current = {r.to_contract_id: r for r in self._repo.current_relations(contract.id, relation)}
        ended = [r for target_id, r in current.items() if target_id not in wanted]
        added = [entry for target_id, entry in wanted.items() if target_id not in current]
        for old in ended:
            old.status, old.ended_at, old.valid_to_block = "historical", now, block
        for target, item in added:
            self._repo.add_relation(
                {
                    "from_contract_id": contract.id,
                    "to_contract_id": target.id,
                    "relation": relation,
                    "status": "current",
                    "evidence_ids": [item.evidence().id],
                    "confidence": confidence,
                    "valid_from_block": block,
                    "observed_at": now,
                }
            )
        if not ended:
            return None
        previous = [self._repo.get(r.to_contract_id) for r in ended]
        return {
            "previous": sorted(to_checksum(c.address) for c in previous if c is not None),
            "current": sorted(to_checksum(target.address) for target, _ in wanted.values()),
        }

    def _evidence(
        self,
        contract: Contract,
        method: str,
        evidence_class: str,
        *,
        component_id: str,
        provider_id: str | None,
        usage_mode: UsageMode,
        job_id: uuid.UUID | None,
        detail: dict[str, Any] | None = None,
        raw_value: bytes | None = None,
        decoded_address: bytes | None = None,
        block_number: int | None = None,
        block_hash: bytes | None = None,
    ) -> ContractEvidence:
        return self._repo.add_evidence(
            {
                "contract_id": contract.id,
                "method": method,
                "evidence_class": evidence_class,
                "block_number": block_number,
                "block_hash": block_hash,
                "raw_value": raw_value,
                "decoded_address": decoded_address,
                "detail": detail or {},
                "source_component_id": component_id,
                "provider_id": provider_id,
                "usage_mode": usage_mode,
                "job_id": job_id,
            }
        )

    # --- readiness --------------------------------------------------------------------------------------------
    def assess(self, contract: Contract) -> str:
        """Deterministic analysis-readiness status, stored on the contract with a human-readable reason."""
        snapshot = self._repo.snapshot(contract.latest_snapshot_id) if contract.latest_snapshot_id else None
        associations = self._discovery.associations_of_contract(contract.id)
        stale = snapshot is not None and self._changed_after(contract, snapshot)
        if contract.kind in ("eoa", "not_deployed"):
            status, reason = "NOT_A_CONTRACT", "no code at this address at the last on-chain check"
        elif stale:
            status, reason = "STALE_SOURCE", "on-chain code changed after the latest source snapshot; re-acquire source"
        elif snapshot is None:
            if contract.verification_status == "BLOCKED_BY_POLICY":
                status, reason = "BLOCKED_BY_POLICY", "no permitted source provider; an operator may upload source"
            else:
                status = "SOURCE_UNAVAILABLE"
                reason = (
                    f"no source snapshot (verification status {contract.verification_status}); "
                    "source-level analysis is not possible without source"
                )
        elif contract.confidence == "CONFLICT" or any(a.review_status == "conflict" for a in associations):
            status, reason = "NEEDS_REVIEW", "conflicting evidence about this contract needs human review"
        elif snapshot.language not in ("solidity", "vyper") or not snapshot.compiler_version:
            status, reason = "INCOMPLETE_METADATA", "language or compiler version unknown for the latest snapshot"
        elif (mismatch := _compiler_mismatch(contract.compiler_hint, snapshot.compiler_version)) is not None:
            status, reason = "NEEDS_REVIEW", mismatch
        elif snapshot.dependency_graph.get("unresolved_imports"):
            missing = len(snapshot.dependency_graph["unresolved_imports"])
            status, reason = "INCOMPLETE_METADATA", f"{missing} import(s) are not contained in the source bundle"
        elif snapshot.contract_name and not declares_contract(
            snapshot.dependency_graph, snapshot.contract_name, snapshot.fully_qualified_name
        ):
            status, reason = "INCOMPLETE_METADATA", f"contract {snapshot.contract_name} is not declared in the bundle"
        else:
            status = "READY"
            reason = f"source snapshot {snapshot.id} ({snapshot.verification_origin}) with compiler metadata"
            if contract.proxy_status == "proxy":
                reason += "; proxy: " + self._implementation_note(contract)
        contract.analysis_readiness, contract.readiness_reason = status, reason[:500]
        return status

    def _implementation_note(self, contract: Contract) -> str:
        relations = [
            r
            for kind in ("implementation", "minimal_proxy_target")
            for r in self._repo.current_relations(contract.id, kind)
        ]
        targets = [c for c in (self._repo.get(r.to_contract_id) for r in relations) if c is not None]
        return "its logic lives in " + ", ".join(
            f"{to_checksum(c.address)} (readiness {c.analysis_readiness})" for c in targets
        )

    def _changed_after(self, contract: Contract, snapshot: SourceSnapshot) -> bool:
        changes = self._repo.evidence_of(contract.id, ["code_hash_change"])
        return bool(changes) and changes[-1].created_at >= snapshot.created_at

    # --- read models --------------------------------------------------------------------------------------------
    def page(
        self,
        *,
        chain_id: int | None,
        verification_status: str | None,
        readiness: str | None,
        limit: int,
        cursor: uuid.UUID | None,
        address_prefix: str | None = None,
    ) -> Page[Contract]:
        return self._repo.page(
            chain_id=chain_id, verification_status=verification_status, readiness=readiness, limit=limit, cursor=cursor,
            address_prefix=address_prefix.lower().removeprefix("0x") if address_prefix else None,
        )  # fmt: skip

    def snapshots(self, contract_id: uuid.UUID) -> list[SourceSnapshot]:
        return self._repo.snapshots_of(self.get(contract_id).id)

    def snapshot(self, snapshot_id: uuid.UUID) -> SourceSnapshot:
        snapshot = self._repo.snapshot(snapshot_id)
        if snapshot is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "snapshot not found")
        return snapshot

    def files(self, snapshot_id: uuid.UUID) -> list[SourceFile]:
        return self._repo.files_of(self.snapshot(snapshot_id).id)

    def file_content(self, snapshot_id: uuid.UUID, file_id: uuid.UUID) -> tuple[str, bytes]:
        row = self._repo.file(file_id)
        if row is None or row.snapshot_id != snapshot_id:
            raise SentinelError(ErrorClass.NOT_FOUND, "source file not found in this snapshot")
        return row.path, self._artifacts.read(self._s, row.artifact_id)

    def abi(self, snapshot_id: uuid.UUID) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        snapshot = self.snapshot(snapshot_id)
        if snapshot.abi_artifact_id is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "this snapshot has no ABI")
        normalized, summary = parse_abi(self._artifacts.read(self._s, snapshot.abi_artifact_id))
        return normalized, summary.as_dict()

    def diff(self, snapshot_id: uuid.UUID) -> dict[str, Any] | None:
        """File-level diff against the superseded snapshot, if there is one."""
        snapshot = self.snapshot(snapshot_id)
        if snapshot.diff_artifact_id is None:
            return None
        loaded: dict[str, Any] = json.loads(self._artifacts.read(self._s, snapshot.diff_artifact_id))
        return loaded

    def evidence(self, contract_id: uuid.UUID) -> list[ContractEvidence]:
        return self._repo.evidence_of(self.get(contract_id).id)

    def relations(self, contract_id: uuid.UUID) -> list[tuple[ContractRelation, Contract, Contract]]:
        out = []
        for relation in self._repo.relations_of(self.get(contract_id).id):
            source, target = self._repo.get(relation.from_contract_id), self._repo.get(relation.to_contract_id)
            assert source is not None
            assert target is not None
            out.append((relation, source, target))
        return out

    def changes(self, contract_id: uuid.UUID) -> list[ContractEvidence]:
        return self._repo.evidence_of(
            self.get(contract_id).id, ["code_hash_change", "relation_change", "source_change"]
        )

    def acquisitions(self, contract_id: uuid.UUID) -> list[SourceAcquisition]:
        return self._repo.acquisitions_of(self.get(contract_id).id)

    def associations(self, contract_id: uuid.UUID) -> list[CandidateRow]:
        contract = self.get(contract_id)
        rows = [self._discovery.candidate(a.id) for a in self._discovery.associations_of_contract(contract.id)]
        return [r for r in rows if r is not None]

    def due_for_change_check(self, chain_ids: list[int], limit: int) -> list[Contract]:
        return self._repo.due_for_change_check(datetime.now(UTC), chain_ids, limit)
