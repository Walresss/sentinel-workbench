"""Discovery use cases: record candidates with provenance, rescore deterministically, run seeds, accept operator
input (D7), human review of candidates, and read models for the API.

Every discovered fact is an insert-only ``discovery_observation`` with a dedup key, so re-running a source never
duplicates history; it only refreshes ``last_verified_at`` on the candidate.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from sentinel.audit import service as audit
from sentinel.compliance.policy import PolicyEngine, UsageMode
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import keccak256, parse_address, to_checksum
from sentinel.db.models import Approval, Contract, DiscoveryObservation, Protocol, ProtocolContract
from sentinel.db.repositories import CampaignRepository, CandidateRow, ChainRepository, DiscoveryRepository, Page
from sentinel.discovery import confidence as conf
from sentinel.discovery.seeds import COMPONENT_ID as SEED_COMPONENT
from sentinel.discovery.seeds import SeedEvidence, SeedSet

OPERATOR_COMPONENT = "data:operator-discovery-input"
OPERATOR_PROVIDER = "operator_input"
_OFFICIAL_SEED_KINDS = {"official_docs", "official_registry"}


@dataclass(frozen=True)
class Provenance:
    component_id: str
    provider_id: str | None
    usage_mode: UsageMode
    raw_response_id: uuid.UUID | None = None
    campaign_id: uuid.UUID | None = None
    job_id: uuid.UUID | None = None


@dataclass(frozen=True)
class Discovery:
    protocol_slug: str
    protocol_name: str
    chain_id: int
    address: bytes
    role: str | None
    method: str
    evidence_type: str
    claim: dict[str, Any]
    evidence: dict[str, Any]
    identity: dict[str, Any]  # what makes this observation unique (dedup)
    block_number: int | None = None
    block_hash: bytes | None = None
    tx_hash: bytes | None = None
    log_index: int | None = None
    watch_key: str | None = None
    protocol_fields: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RecordResult:
    association_id: uuid.UUID
    observation_id: uuid.UUID | None  # None = duplicate (already observed)


@dataclass
class SeedRunReport:
    revision: str
    protocols: int = 0
    candidates_seen: int = 0
    new_observations: int = 0
    duplicates: int = 0
    skipped_chains: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class FoundContract:
    contract: Contract
    role: str | None
    contract_name: str | None
    findings: int


@dataclass(frozen=True)
class FoundProject:
    protocol: Protocol
    claim: dict[str, Any]
    found_at: datetime
    contracts: list[FoundContract]


def dedup_key(
    method: str, subject: str, chain_id: int | None, address: bytes | None, slug: str, identity: Any
) -> bytes:
    canonical = json.dumps(
        {
            "method": method,
            "subject": subject,
            "chain": chain_id,
            "address": address.hex() if address else None,
            "protocol": slug,
            "identity": identity,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode()).digest()


def _evidence_type_for_seed(kinds: set[Any], official: str) -> str:
    return official if kinds & _OFFICIAL_SEED_KINDS else "seed"


class DiscoveryService:
    def __init__(self, session: Session, rules: conf.ConfidenceRules) -> None:
        self._s = session
        self._rules = rules
        self._repo = DiscoveryRepository(session)
        self._chains = ChainRepository(session)

    # --- recording -------------------------------------------------------------------------------------------
    def _protocol(self, slug: str, name: str, fields: dict[str, Any], now: datetime) -> Protocol:
        protocol = self._repo.insert_protocol_if_absent(
            {"id": uuid.uuid4(), "canonical_slug": slug, "name": name, **fields}
        )
        protocol.last_seen_at = now
        return protocol

    def record_candidate(self, d: Discovery, prov: Provenance, *, now: datetime | None = None) -> RecordResult:
        now = now or datetime.now(UTC)
        if self._chains.get(d.chain_id) is None:
            raise SentinelError(ErrorClass.NOT_FOUND, f"chain {d.chain_id} is not in the chain registry")
        if len(d.address) != 20:
            raise SentinelError(ErrorClass.INVALID_INPUT, "address must be 20 bytes")
        protocol = self._protocol(d.protocol_slug, d.protocol_name, d.protocol_fields, now)
        contract = self._repo.insert_contract_if_absent(d.chain_id, d.address)
        association = self._repo.insert_association_if_absent(
            {"id": uuid.uuid4(), "protocol_id": protocol.id, "contract_id": contract.id, "role": d.role,
             "evidence_type": d.evidence_type}
        )  # fmt: skip
        observation_id = self._repo.add_observation(
            {
                "id": uuid.uuid4(),
                "dedup_key": dedup_key(
                    d.method, "protocol_contract", d.chain_id, d.address, d.protocol_slug, d.identity
                ),
                "method": d.method,
                "subject_type": "protocol_contract",
                "protocol_id": protocol.id,
                "contract_id": contract.id,
                "chain_id": d.chain_id,
                "claim": d.claim,
                "evidence": d.evidence,
                "evidence_type": d.evidence_type,
                "watch_key": d.watch_key,
                "block_number": d.block_number,
                "block_hash": d.block_hash,
                "tx_hash": d.tx_hash,
                "log_index": d.log_index,
                "observed_at": now,
                "source_component_id": prov.component_id,
                "provider_id": prov.provider_id,
                "usage_mode": prov.usage_mode,
                "raw_response_id": prov.raw_response_id,
                "campaign_id": prov.campaign_id,
                "job_id": prov.job_id,
            }
        )
        if association.role is None and d.role:
            association.role = d.role
        association.last_verified_at = now
        contract.last_verified_at = now
        self.rescore(association)
        return RecordResult(association.id, observation_id)

    def record_protocol_fact(
        self, slug: str, name: str, fields: dict[str, Any], *, method: str, evidence_type: str,
        claim: dict[str, Any], evidence: dict[str, Any], identity: Any, prov: Provenance,
    ) -> tuple[Protocol, uuid.UUID | None]:  # fmt: skip
        now = datetime.now(UTC)
        protocol = self._protocol(slug, name, fields, now)
        obs_id = self._repo.add_observation(
            {
                "id": uuid.uuid4(),
                "dedup_key": dedup_key(method, "protocol", None, None, slug, identity),
                "method": method,
                "subject_type": "protocol",
                "protocol_id": protocol.id,
                "claim": claim,
                "evidence": evidence,
                "evidence_type": evidence_type,
                "observed_at": now,
                "source_component_id": prov.component_id,
                "provider_id": prov.provider_id,
                "usage_mode": prov.usage_mode,
                "campaign_id": prov.campaign_id,
                "job_id": prov.job_id,
            }
        )
        self._rescore_protocol(protocol)
        return protocol, obs_id

    def record_listing(
        self, *, slug: str, name: str, category: str | None, chain_ids: list[int], evidence: dict[str, Any],
        source: str, prov: Provenance,
    ) -> tuple[Protocol, int, int]:  # fmt: skip
        """Record a third-party listing (method provider_listing, evidence class third_party_metadata).

        Stores only identifiers: the protocol (slug/name/category, only if it is new) plus one observation for the
        listing and one per listed registry chain. Returns (protocol, new observations, duplicates)."""
        now = datetime.now(UTC)
        claim = {"name": name, "category": category, "listed_chain_ids": sorted(chain_ids), "source": source}
        protocol, obs_id = self.record_protocol_fact(
            slug, name, {"category": category}, method="provider_listing", evidence_type="provider_listing",
            claim=claim, evidence=evidence, identity={"source": source, "slug": slug}, prov=prov,
        )  # fmt: skip
        new, dup = (1, 0) if obs_id else (0, 1)
        for chain_id in sorted(set(chain_ids)):
            chain_obs = self._repo.add_observation(
                {
                    "id": uuid.uuid4(),
                    "dedup_key": dedup_key(
                        "provider_listing", "protocol_chain", chain_id, None, slug, {"source": source}
                    ),
                    "method": "provider_listing",
                    "subject_type": "protocol_chain",
                    "protocol_id": protocol.id,
                    "chain_id": chain_id,
                    "claim": {"listed_on_chain": chain_id, "source": source},
                    "evidence": evidence,
                    "evidence_type": "provider_listing",
                    "observed_at": now,
                    "source_component_id": prov.component_id,
                    "provider_id": prov.provider_id,
                    "usage_mode": prov.usage_mode,
                    "campaign_id": prov.campaign_id,
                    "job_id": prov.job_id,
                }
            )
            new, dup = (new + 1, dup) if chain_obs else (new, dup + 1)
        return protocol, new, dup

    def record_code_check(
        self, contract: Contract, code: bytes, block_number: int, block_hash: bytes, prov: Provenance
    ) -> uuid.UUID | None:
        present = len(code) > 0
        code_hash = keccak256(code) if present else None
        obs_id = self._repo.add_observation(
            {
                "id": uuid.uuid4(),
                "dedup_key": dedup_key("event_index", "contract", contract.chain_id, contract.address, "",
                                       {"code_hash": code_hash.hex() if code_hash else None}),
                "method": "event_index",
                "subject_type": "contract",
                "contract_id": contract.id,
                "chain_id": contract.chain_id,
                "claim": {"code_present": present, "code_hash": "0x" + code_hash.hex() if code_hash else None,
                          "note": None if present else "no code: externally owned account or not deployed"},
                "evidence": {"rpc": "eth_getCode", "block_number": block_number, "block_hash": "0x" + block_hash.hex()},
                "evidence_type": "onchain_code",
                "block_number": block_number,
                "block_hash": block_hash,
                "observed_at": datetime.now(UTC),
                "source_component_id": prov.component_id,
                "provider_id": prov.provider_id,
                "usage_mode": prov.usage_mode,
                "raw_response_id": prov.raw_response_id,
                "campaign_id": prov.campaign_id,
                "job_id": prov.job_id,
            }
        )  # fmt: skip
        contract.kind = "contract" if present else "not_deployed"
        contract.code_hash = code_hash
        contract.code_checked_block = block_number
        contract.last_verified_at = datetime.now(UTC)
        for association in self._repo.associations_of_contract(contract.id):
            self.rescore(association)
        return obs_id

    def retract(self, observations: list[DiscoveryObservation], reason: str, prov: Provenance) -> int:
        """Insert-only retraction of observations from orphaned blocks, then rescore what they supported."""
        count = 0
        touched: set[uuid.UUID] = set()
        for obs in observations:
            new_id = self._repo.add_observation(
                {
                    "id": uuid.uuid4(),
                    "dedup_key": dedup_key("reorg_retraction", obs.subject_type, obs.chain_id, None, "",
                                           {"retracts": str(obs.id)}),
                    "method": "reorg_retraction",
                    "subject_type": obs.subject_type,
                    "protocol_id": obs.protocol_id,
                    "contract_id": obs.contract_id,
                    "chain_id": obs.chain_id,
                    "claim": {"retracts": str(obs.id), "reason": reason},
                    "evidence": {"orphaned_block_number": obs.block_number,
                                 "orphaned_block_hash": "0x" + obs.block_hash.hex() if obs.block_hash else None},
                    "watch_key": obs.watch_key,
                    "observed_at": datetime.now(UTC),
                    "source_component_id": prov.component_id,
                    "provider_id": prov.provider_id,
                    "usage_mode": prov.usage_mode,
                    "campaign_id": prov.campaign_id,
                    "job_id": prov.job_id,
                }
            )  # fmt: skip
            if new_id is not None:
                count += 1
            if obs.protocol_id and obs.contract_id:
                association = self._repo.association_for(obs.protocol_id, obs.contract_id)
                if association is not None and association.id not in touched:
                    touched.add(association.id)
                    self.rescore(association)
        return count

    # --- scoring ----------------------------------------------------------------------------------------------
    def _facts(self, observations: list[DiscoveryObservation]) -> list[conf.Fact]:
        retracted = self._repo.retracted_ids([o.id for o in observations])
        return [
            conf.Fact(o.id, o.evidence_type, o.method, o.source_component_id, o.usage_mode, dict(o.claim),
                      retracted=o.id in retracted)
            for o in observations
        ]  # fmt: skip

    def rescore(self, association: ProtocolContract) -> None:
        contract = self._repo.contract(association.contract_id)
        protocol = self._repo.protocol(association.protocol_id)
        if contract is None or protocol is None:  # pragma: no cover - FK guarantees both
            raise SentinelError(ErrorClass.NOT_FOUND, "association refers to a missing row")
        facts = self._facts(self._repo.observations_supporting(association.protocol_id, association.contract_id))
        result = conf.score(facts, self._rules)
        association.confidence = result.level
        association.confidence_score = result.score
        association.confidence_basis = result.basis
        if result.best_evidence_type and result.best_evidence_type != association.evidence_type:
            association.evidence_type = result.best_evidence_type
        association.review_status = conf.review_status(association.review_status, result, self._rules)
        chain = self._chains.get(contract.chain_id)
        active_modes = {f.usage_mode for f in facts if not f.retracted and f.method != "reorg_retraction"}
        association.research_eligibility, association.eligibility_reason = conf.eligibility(
            review=association.review_status,
            level=result.level,
            chain_enabled=bool(chain and chain.enabled),
            contract_kind=contract.kind,
            usage_modes=active_modes,
        )
        association.updated_at = datetime.now(UTC)
        self._rollup_contract(contract)
        self._rescore_protocol(protocol)

    def _rollup_contract(self, contract: Contract) -> None:
        rows = [a for a in self._repo.associations_of_contract(contract.id) if a.review_status != "rejected"]
        if not rows:
            return
        if any(a.confidence == "CONFLICT" for a in rows):
            contract.confidence, contract.confidence_score = "CONFLICT", max(a.confidence_score for a in rows)
        else:
            top = max(rows, key=lambda a: a.confidence_score)
            contract.confidence, contract.confidence_score = top.confidence, top.confidence_score
        contract.confidence_basis = {"from_associations": [str(a.id) for a in rows]}
        contract.updated_at = datetime.now(UTC)

    def _rescore_protocol(self, protocol: Protocol) -> None:
        own = [o for o in self._repo.observations_of_protocol(protocol.id) if o.subject_type == "protocol"]
        own_result = conf.score(self._facts(own), self._rules)
        associations = [a for a in self._repo.associations_of_protocol(protocol.id) if a.review_status != "rejected"]
        best = max([own_result.score, *(a.confidence_score for a in associations if a.confidence != "CONFLICT")])
        protocol.confidence_score = best
        protocol.confidence = self._rules.level_for(best)
        protocol.confidence_basis = {
            "rules_revision": self._rules.revision,
            "protocol_observations": own_result.basis["observation_ids"],
            "associations": [str(a.id) for a in associations],
        }
        protocol.updated_at = datetime.now(UTC)

    # --- sources ------------------------------------------------------------------------------------------------
    def run_seeds(
        self, seeds: SeedSet, *, chains: list[int] | None, protocols: list[str] | None, prov: Provenance
    ) -> SeedRunReport:
        PolicyEngine(self._s).require(SEED_COMPONENT, prov.usage_mode, "store")
        report = SeedRunReport(revision=seeds.revision)
        for loaded in seeds.for_protocols(protocols):
            seed = loaded.file
            proto = seed.protocol
            fields = {"category": proto.category, "website_url": proto.website_url, "docs_url": proto.docs_url,
                      "seed_tier": proto.tier, "status": "active"}  # fmt: skip
            kinds = {e.kind for e in seed.evidence.values()}
            self.record_protocol_fact(
                proto.slug, proto.name, fields, method="seed",
                evidence_type=_evidence_type_for_seed(kinds, "official_docs"),
                claim={"name": proto.name, "category": proto.category, "tier": proto.tier},
                evidence={"seed_file": loaded.path, "seed_revision": seeds.revision,
                          "citations": [_cite(e) for e in seed.evidence.values()]},
                identity={"seed_file": loaded.path}, prov=prov,
            )  # fmt: skip
            report.protocols += 1
            for dep in seed.deployments:
                if chains is not None and dep.chain_id not in chains:
                    continue
                if self._chains.get(dep.chain_id) is None:
                    report.skipped_chains.append(f"{proto.slug}: chain {dep.chain_id} not in the chain registry")
                    continue
                for c in dep.contracts:
                    cites = [seed.evidence[k] for k in c.evidence]
                    etype = _evidence_type_for_seed({e.kind for e in cites}, "official_docs")
                    result = self.record_candidate(
                        Discovery(
                            protocol_slug=proto.slug, protocol_name=proto.name, protocol_fields=fields,
                            chain_id=dep.chain_id, address=c.raw, role=c.role, method="seed", evidence_type=etype,
                            claim={"role": c.role, "address": to_checksum(c.raw)},
                            evidence={"seed_file": loaded.path, "seed_revision": seeds.revision,
                                      "citations": [_cite(e) for e in cites]},
                            identity={"seed_file": loaded.path, "role": c.role,
                                      "citations": sorted(e.url for e in cites)},
                        ),
                        prov,
                    )  # fmt: skip
                    report.candidates_seen += 1
                    if result.observation_id is None:
                        report.duplicates += 1
                    else:
                        report.new_observations += 1
        return report

    def operator_target(
        self, *, chain_id: int, address: str, protocol_slug: str, protocol_name: str, role: str | None,
        evidence_url: str, note: str, usage_mode: UsageMode, by: uuid.UUID,
    ) -> RecordResult:  # fmt: skip
        raw = parse_address(address)
        PolicyEngine(self._s).require(OPERATOR_COMPONENT, usage_mode, "store", actor_type="user", actor_id=by)
        prov = Provenance(OPERATOR_COMPONENT, OPERATOR_PROVIDER, usage_mode)
        result = self.record_candidate(
            Discovery(
                protocol_slug=protocol_slug, protocol_name=protocol_name, chain_id=chain_id, address=raw, role=role,
                method="operator_target", evidence_type="operator_assertion",
                claim={"role": role, "address": to_checksum(raw), "note": note[:500]},
                evidence={"url": evidence_url, "submitted_by": str(by)},
                identity={"url": evidence_url, "by": str(by)},
            ),
            prov,
        )  # fmt: skip
        audit.record(
            self._s,
            actor_type="user",
            actor_id=by,
            action="discovery.target_submitted",
            object_type="protocol_contract",
            object_id=str(result.association_id),
            details={"chain_id": chain_id, "address": to_checksum(raw), "protocol": protocol_slug},
        )
        return result

    def operator_protocol(
        self, *, slug: str, name: str, category: str | None, website_url: str | None, docs_url: str | None,
        evidence_url: str, usage_mode: UsageMode, by: uuid.UUID,
    ) -> Protocol:  # fmt: skip
        PolicyEngine(self._s).require(OPERATOR_COMPONENT, usage_mode, "store", actor_type="user", actor_id=by)
        fields = {"category": category, "website_url": website_url, "docs_url": docs_url}
        protocol, _ = self.record_protocol_fact(
            slug, name, fields, method="operator_target", evidence_type="operator_assertion",
            claim={"name": name, "category": category}, evidence={"url": evidence_url, "submitted_by": str(by)},
            identity={"url": evidence_url, "by": str(by)},
            prov=Provenance(OPERATOR_COMPONENT, OPERATOR_PROVIDER, usage_mode),
        )  # fmt: skip
        audit.record(self._s, actor_type="user", actor_id=by, action="discovery.protocol_submitted",
                     object_type="protocol", object_id=str(protocol.id), details={"slug": slug})  # fmt: skip
        return protocol

    def review_candidate(self, association_id: uuid.UUID, *, decision: str, reason: str, by: uuid.UUID) -> CandidateRow:
        row = self._repo.candidate(association_id)
        if row is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "candidate not found")
        if decision not in ("confirmed", "rejected"):
            raise SentinelError(ErrorClass.INVALID_INPUT, "decision must be confirmed or rejected")
        CampaignRepository(self._s).add_approval(
            Approval(subject_type="protocol_contract", subject_id=association_id,
                     decision="approved" if decision == "confirmed" else "rejected", approver_id=by, reason=reason)
        )  # fmt: skip
        row.association.review_status = decision
        row.association.reviewed_by = by
        row.association.reviewed_at = datetime.now(UTC)
        self.rescore(row.association)
        audit.record(
            self._s,
            actor_type="user",
            actor_id=by,
            action=f"discovery.candidate_{decision}",
            object_type="protocol_contract",
            object_id=str(association_id),
            details={"reason": reason[:500]},
        )
        return row

    def refresh_eligibility(self, chain_id: int) -> int:
        """Re-evaluate candidates of a chain (e.g. after it was enabled/disabled)."""
        page = self._repo.candidates_page(chain_id=chain_id, protocol_id=None, eligibility=None, confidence=None,
                                          evidence_type=None, limit=10_000, cursor=None)  # fmt: skip
        for row in page.items:
            self.rescore(row.association)
        return len(page.items)

    # --- read models --------------------------------------------------------------------------------------------
    def candidates(self, **filters: Any) -> Page[CandidateRow]:
        return self._repo.candidates_page(**filters)

    def candidate(self, association_id: uuid.UUID) -> tuple[CandidateRow, list[DiscoveryObservation], set[uuid.UUID]]:
        row = self._repo.candidate(association_id)
        if row is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "candidate not found")
        observations = self._repo.observations_supporting(row.association.protocol_id, row.association.contract_id)
        retracted = self._repo.retracted_ids([o.id for o in observations])
        return row, observations, retracted

    def protocols(self, **filters: Any) -> Page[Protocol]:
        return self._repo.protocols_page(**filters)

    def protocol(self, protocol_id: uuid.UUID) -> tuple[Protocol, list[int], list[DiscoveryObservation]]:
        protocol = self._repo.protocol(protocol_id)
        if protocol is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "protocol not found")
        return protocol, self._repo.protocol_chain_ids(protocol_id), self._repo.observations_of_protocol(protocol_id)

    def first_methods(self, rows: list[CandidateRow]) -> dict[tuple[uuid.UUID, uuid.UUID], str]:
        return self._repo.first_methods([r.contract.id for r in rows])

    def small_projects(self, limit: int) -> list[FoundProject]:
        rows = self._repo.seen_by("small_project", limit)
        contracts = [c for _, _, links in rows for _, c in links]
        counts = self._repo.finding_counts([c.id for c in contracts])
        names = self._repo.contract_names([c.latest_snapshot_id for c in contracts if c.latest_snapshot_id])
        return [
            FoundProject(
                protocol,
                fact.claim,
                fact.observed_at,
                [
                    FoundContract(c, link.role, names.get(c.latest_snapshot_id), counts.get(c.id, 0))
                    for link, c in links
                ],
            )
            for protocol, fact, links in rows
        ]

    def observations(self, **filters: Any) -> Page[DiscoveryObservation]:
        return self._repo.observations_page(**filters)

    def summary(self) -> dict[str, int]:
        return self._repo.counts()


def _cite(e: SeedEvidence) -> dict[str, str]:
    return {"kind": e.kind, "url": e.url, "checked_at": e.checked_at.isoformat(), "note": e.note}
