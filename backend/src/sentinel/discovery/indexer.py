"""Watch-list driven, resumable chain indexer (ADR-029).

Scope is explicit: only seeded factories (creation events), seeded registries (view getters at the finalized block)
and seeded deployers are read, and each run is bounded by a block budget. Never a full-chain index.

Reliability:
- Checkpoints: per (chain, provider, watch) cursor with the last indexed block and its hash, plus a ring of recent
  (block, hash) checkpoints. Each chunk is committed together with the cursor (all or nothing).
- Reorg handling: before advancing, the stored hash must still be canonical. If not, the cursor rewinds to the newest
  checkpoint that is still canonical and observations above it are retracted (insert-only); beyond the checkpoint
  window the cursor is put into ``error`` for an operator.
- Chunk consistency: the hash of the chunk's last block is read before and after ``eth_getLogs``; a change means the
  chain moved under us, so the chunk is retried instead of recording logs from a possibly orphaned branch.
- Duplicates: observations carry dedup keys (block hash, tx hash, log index), so re-reading a range is harmless.
"""

from __future__ import annotations

import uuid
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import decode_address, decode_address_array, to_checksum, word, word_to_address
from sentinel.db.repositories import DiscoveryRepository, IndexerRepository
from sentinel.db.session import transaction
from sentinel.discovery.confidence import ConfidenceRules
from sentinel.discovery.seeds import LoadedSeed, SeedDeployer, SeedFactory, SeedRegistry
from sentinel.discovery.service import Discovery, DiscoveryService, Provenance
from sentinel.providers.evm import BlockRef, EvmRpc

CHECKPOINT_WINDOW = 32
_OFFICIAL = {"official_docs", "official_registry"}


@dataclass(frozen=True)
class Watch:
    kind: str  # factory | registry | deployer
    seed: LoadedSeed
    spec: SeedFactory | SeedRegistry | SeedDeployer

    @property
    def key(self) -> str:
        address = self.spec.raw.hex()
        if isinstance(self.spec, SeedFactory):
            return f"factory:{address}:{self.spec.topic0.hex()}"
        if isinstance(self.spec, SeedRegistry):
            return f"registry:{address}:{self.spec.selector.hex()}"
        return f"deployer:{address}"

    def official(self) -> bool:
        return any(self.seed.file.evidence[k].kind in _OFFICIAL for k in self.spec.evidence)

    def citations(self) -> list[str]:
        return [self.seed.file.evidence[k].url for k in self.spec.evidence]


def watches_for(seeds: list[LoadedSeed], chain_id: int, methods: AbstractSet[str]) -> list[Watch]:
    out: list[Watch] = []
    for seed in seeds:
        for dep in seed.file.deployments:
            if dep.chain_id != chain_id:
                continue
            if "factory" in methods:
                out += [Watch("factory", seed, f) for f in dep.factories]
            if "registry" in methods:
                out += [Watch("registry", seed, r) for r in dep.registries]
            if "deployment" in methods:
                out += [Watch("deployer", seed, d) for d in dep.deployers]
    return out


@dataclass
class WatchProgress:
    watch_key: str
    from_block: int | None = None
    to_block: int | None = None
    logs_seen: int = 0
    candidates_seen: int = 0
    new_observations: int = 0
    reorgs: list[dict[str, Any]] = field(default_factory=list)
    skipped_blocks: list[dict[str, int]] = field(default_factory=list)  # ranges the provider cannot serve: a gap
    status: str = "ok"
    note: str | None = None


class ChainIndexer:
    def __init__(
        self,
        factory: sessionmaker[Session],
        rpc: EvmRpc,
        rules: ConfidenceRules,
        *,
        usage_mode: str,
        campaign_id: uuid.UUID | None,
        job_id: uuid.UUID | None,
        chunk_size: int | None = None,
    ) -> None:
        self._factory = factory
        self._rpc = rpc
        self._rules = rules
        self._usage_mode = usage_mode
        self._campaign_id = campaign_id
        self._job_id = job_id
        self._chunk = min(chunk_size or rpc.max_log_range, rpc.max_log_range)

    def _prov(self) -> Provenance:
        return Provenance(
            self._rpc.component_id,
            self._rpc.provider_id,
            self._usage_mode,  # type: ignore[arg-type]
            raw_response_id=self._rpc.client.last_raw_response_id,
            campaign_id=self._campaign_id,
            job_id=self._job_id,
        )

    # --- cursors and reorgs ----------------------------------------------------------------------------------
    def _cursor(self, session: Session, watch_key: str, initial_last_block: int) -> Any:
        repo = IndexerRepository(session)
        repo.insert_cursor_if_absent(
            {"id": uuid.uuid4(), "chain_id": self._rpc.chain_id, "provider_id": self._rpc.provider_id,
             "watch_key": watch_key, "last_block": initial_last_block, "mode": "finalized", "checkpoints": []}
        )  # fmt: skip
        cursor = repo.cursor_for_update(self._rpc.chain_id, self._rpc.provider_id, watch_key)
        assert cursor is not None
        return cursor

    def _check_reorg(self, session: Session, cursor: Any, progress: WatchProgress) -> bool:
        """True if the cursor is on the canonical chain (possibly after rewinding); False after a deep reorg.

        A deep reorg puts the cursor into ``error`` and returns normally, so that status is committed with the
        chunk transaction (an exception would roll it back)."""
        if cursor.last_block_hash is None or cursor.last_block < 0:
            return True
        canonical = self._rpc.block(cursor.last_block).hash
        if canonical == cursor.last_block_hash:
            return True
        ancestor: dict[str, Any] | None = None
        for cp in reversed(cursor.checkpoints[:-1] if cursor.checkpoints else []):
            if self._rpc.block(int(cp["block"])).hash == bytes.fromhex(cp["hash"]):
                ancestor = cp
                break
        if ancestor is None:
            cursor.status = "error"
            cursor.status_reason = (
                f"reorg deeper than the {len(cursor.checkpoints)} stored checkpoints at block {cursor.last_block}; "
                "operator action required"
            )
            cursor.updated_at = datetime.now(UTC)
            progress.status, progress.note = "error", cursor.status_reason
            return False
        ancestor_block = int(ancestor["block"])
        # Only observations whose block is no longer canonical are orphaned: blocks between the ancestor checkpoint
        # and the actual fork point are still valid and must keep their evidence.
        canonical_hash: dict[int, bytes] = {}
        orphaned = []
        for obs in DiscoveryRepository(session).watch_observations_after(
            self._rpc.chain_id, cursor.provider_id, cursor.watch_key, ancestor_block
        ):
            number = int(obs.block_number or 0)
            if number not in canonical_hash:
                canonical_hash[number] = self._rpc.block(number).hash
            if obs.block_hash != canonical_hash[number]:
                orphaned.append(obs)
        retracted = DiscoveryService(session, self._rules).retract(
            orphaned, f"chain reorganisation: block {cursor.last_block} no longer canonical", self._prov()
        )
        progress.reorgs.append(
            {"detected_at_block": cursor.last_block, "rewound_to": ancestor_block, "retracted": retracted}
        )
        cursor.last_block = ancestor_block
        cursor.last_block_hash = bytes.fromhex(ancestor["hash"])
        cursor.checkpoints = [cp for cp in cursor.checkpoints if int(cp["block"]) <= ancestor_block]
        return True

    @staticmethod
    def _advance_cursor(cursor: Any, ref: BlockRef) -> None:
        cursor.last_block = ref.number
        cursor.last_block_hash = ref.hash
        cursor.checkpoints = [*cursor.checkpoints, {"block": ref.number, "hash": ref.hash.hex()}][-CHECKPOINT_WINDOW:]
        cursor.status = "active"
        cursor.status_reason = None
        now = datetime.now(UTC)
        cursor.last_run_at = now
        cursor.updated_at = now

    # --- factories (D2: creation events) -----------------------------------------------------------------------
    def advance_factory(self, watch: Watch, *, start_block: int, max_blocks: int) -> WatchProgress:
        spec = watch.spec
        assert isinstance(spec, SeedFactory)
        progress = WatchProgress(watch.key)
        finalized = self._rpc.finalized_block()
        remaining = max_blocks
        while remaining > 0:
            with transaction(self._factory) as session:
                cursor = self._cursor(session, watch.key, start_block - 1)
                if cursor.status == "error":
                    progress.status, progress.note = "error", cursor.status_reason
                    return progress
                if not self._check_reorg(session, cursor, progress):
                    return progress
                start = cursor.last_block + 1
                if start > finalized.number:
                    progress.note = "caught up with the finalized block"
                    cursor.last_run_at = datetime.now(UTC)
                    return progress
                if self._rpc.max_log_age is not None and start < finalized.number - self._rpc.max_log_age:
                    oldest = finalized.number - self._rpc.max_log_age
                    progress.skipped_blocks.append({"from": start, "to": oldest - 1})
                    start = oldest  # recorded as a coverage gap, never silently
                end = min(start + self._chunk - 1, finalized.number, start + remaining - 1)
                before = self._rpc.block(end)
                logs = self._rpc.get_logs([spec.raw], [spec.topic0], start, end)
                after = self._rpc.block(end)
                if before.hash != after.hash:
                    raise SentinelError(ErrorClass.TRANSIENT, f"chain moved during range {start}-{end}; retrying")
                service = DiscoveryService(session, self._rules)
                for log in logs:
                    if log.removed or log.address != spec.raw or not log.topics or log.topics[0] != spec.topic0:
                        continue
                    if log.block_number == end and log.block_hash != after.hash:
                        raise SentinelError(ErrorClass.TRANSIENT, "log block hash does not match the canonical block")
                    progress.logs_seen += 1
                    child = self._child(spec, log.topics, log.data)
                    result = service.record_candidate(
                        Discovery(
                            protocol_slug=watch.seed.file.protocol.slug,
                            protocol_name=watch.seed.file.protocol.name,
                            chain_id=self._rpc.chain_id,
                            address=child,
                            role=spec.child_role,
                            method="factory",
                            evidence_type="official_factory" if watch.official() else "seed",
                            claim={"role": spec.child_role, "address": to_checksum(child),
                                   "created_by_factory": to_checksum(spec.raw), "event": spec.event},
                            evidence={"tx_hash": "0x" + log.tx_hash.hex(), "log_index": log.log_index,
                                      "block_number": log.block_number, "block_hash": "0x" + log.block_hash.hex(),
                                      "factory_citations": watch.citations(), "seed_file": watch.seed.path},
                            identity={"block_hash": log.block_hash.hex(), "tx": log.tx_hash.hex(),
                                      "log_index": log.log_index},
                            block_number=log.block_number, block_hash=log.block_hash, tx_hash=log.tx_hash,
                            log_index=log.log_index, watch_key=watch.key,
                        ),
                        self._prov(),
                    )  # fmt: skip
                    progress.candidates_seen += 1
                    if result.observation_id is not None:
                        progress.new_observations += 1
                progress.from_block = progress.from_block if progress.from_block is not None else start
                progress.to_block = end
                self._advance_cursor(cursor, after)
                remaining -= end - start + 1
        progress.note = f"block budget ({max_blocks}) used"
        return progress

    @staticmethod
    def _child(spec: SeedFactory, topics: list[bytes], data: bytes) -> bytes:
        if spec.child.in_ == "topic":
            if spec.child.word < 1 or spec.child.word >= len(topics):
                raise SentinelError(ErrorClass.INVALID_RESPONSE, "factory event lacks the configured child topic")
            return word_to_address(topics[spec.child.word])
        return word_to_address(word(data, spec.child.word))

    # --- registries (D2: view getters at the finalized block) --------------------------------------------------
    def read_registry(self, watch: Watch) -> WatchProgress:
        spec = watch.spec
        assert isinstance(spec, SeedRegistry)
        progress = WatchProgress(watch.key)
        finalized = self._rpc.finalized_block()
        raw = self._rpc.call_view(spec.raw, spec.selector, b"", finalized.number)
        children = decode_address_array(raw) if spec.returns == "address[]" else [decode_address(raw)]
        progress.from_block = progress.to_block = finalized.number
        with transaction(self._factory) as session:
            service = DiscoveryService(session, self._rules)
            for child in children:
                result = service.record_candidate(
                    Discovery(
                        protocol_slug=watch.seed.file.protocol.slug,
                        protocol_name=watch.seed.file.protocol.name,
                        chain_id=self._rpc.chain_id,
                        address=child,
                        role=spec.child_role,
                        method="registry",
                        evidence_type="official_registry" if watch.official() else "seed",
                        claim={"role": spec.child_role, "address": to_checksum(child),
                               "listed_by_registry": to_checksum(spec.raw), "getter": spec.getter},
                        evidence={"rpc": "eth_call", "registry": to_checksum(spec.raw), "getter": spec.getter,
                                  "block_number": finalized.number, "block_hash": "0x" + finalized.hash.hex(),
                                  "registry_citations": watch.citations(), "seed_file": watch.seed.path},
                        identity={"registry": spec.raw.hex(), "getter": spec.getter, "child": child.hex()},
                        block_number=finalized.number, block_hash=finalized.hash, watch_key=watch.key,
                    ),
                    self._prov(),
                )  # fmt: skip
                progress.candidates_seen += 1
                if result.observation_id is not None:
                    progress.new_observations += 1
            cursor = self._cursor(session, watch.key, finalized.number - 1)
            self._advance_cursor(cursor, finalized)
        return progress

    # --- deployers (D4: top-level contract creations by a watched deployer) -------------------------------------
    def advance_deployer(self, watch: Watch, *, start_block: int, max_blocks: int) -> WatchProgress:
        spec = watch.spec
        assert isinstance(spec, SeedDeployer)
        progress = WatchProgress(watch.key)
        finalized = self._rpc.finalized_block()
        deployer = "0x" + spec.raw.hex()
        for _ in range(max_blocks):
            with transaction(self._factory) as session:
                cursor = self._cursor(session, watch.key, start_block - 1)
                if cursor.status == "error":
                    progress.status, progress.note = "error", cursor.status_reason
                    return progress
                if not self._check_reorg(session, cursor, progress):
                    return progress
                number = cursor.last_block + 1
                if number > finalized.number:
                    progress.note = "caught up with the finalized block"
                    return progress
                block = self._rpc.block_with_transactions(number)
                ref = BlockRef(number, bytes.fromhex(str(block["hash"])[2:]))
                service = DiscoveryService(session, self._rules)
                for tx in block.get("transactions") or []:
                    if not isinstance(tx, dict) or str(tx.get("from", "")).lower() != deployer or tx.get("to"):
                        continue
                    tx_hash = bytes.fromhex(str(tx["hash"])[2:])
                    receipt = self._rpc.receipt(tx_hash)
                    created = (receipt or {}).get("contractAddress")
                    if not created or (receipt or {}).get("status") not in ("0x1", 1):
                        continue
                    child = bytes.fromhex(str(created)[2:])
                    result = service.record_candidate(
                        Discovery(
                            protocol_slug=watch.seed.file.protocol.slug,
                            protocol_name=watch.seed.file.protocol.name,
                            chain_id=self._rpc.chain_id, address=child, role=spec.child_role, method="deployment",
                            evidence_type="deployer_match",
                            claim={"role": spec.child_role, "address": to_checksum(child),
                                   "deployed_by": to_checksum(spec.raw)},
                            evidence={"tx_hash": "0x" + tx_hash.hex(), "block_number": number,
                                      "block_hash": "0x" + ref.hash.hex(), "deployer_citations": watch.citations()},
                            identity={"block_hash": ref.hash.hex(), "tx": tx_hash.hex()},
                            block_number=number, block_hash=ref.hash, tx_hash=tx_hash, watch_key=watch.key,
                        ),
                        self._prov(),
                    )  # fmt: skip
                    progress.candidates_seen += 1
                    if result.observation_id is not None:
                        progress.new_observations += 1
                progress.from_block = progress.from_block if progress.from_block is not None else number
                progress.to_block = number
                self._advance_cursor(cursor, ref)
        progress.note = f"block budget ({max_blocks}) used"
        return progress

    # --- address validation --------------------------------------------------------------
    def check_code(self, limit: int) -> int:
        finalized = self._rpc.finalized_block()
        checked = 0
        with transaction(self._factory) as session:
            repo = DiscoveryRepository(session)
            service = DiscoveryService(session, self._rules)
            for contract in repo.contracts_needing_code_check(self._rpc.chain_id, limit):
                code = self._rpc.get_code(contract.address, finalized.number)
                service.record_code_check(contract, code, finalized.number, finalized.hash, self._prov())
                checked += 1
        return checked
