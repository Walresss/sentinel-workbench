"""Deterministic half of finding intelligence: stored tool warnings -> normalized, deduplicated findings (ADR-040).

Runs in a worker. It links every warning to its finding, compares source versions and computes the review order. It
never sets a severity and never changes a status: those are human decisions (``findings.service``).
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from sentinel.analysis import adapters
from sentinel.audit import service as audit
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.ids import uuid7
from sentinel.db.models import Contract, Finding, SourceSnapshot
from sentinel.db.repositories import AnalysisRepository, ContractRepository, FindingRepository
from sentinel.findings.locate import Place, SourceIndex, digest, narrowest
from sentinel.findings.rules import FindingRules, is_dependency, normalized_confidence, prioritize

_USABLE_RUNS = ("COMPLETED", "COMPLETED_WITH_ERRORS")
DISMISSED = ("rejected", "likely_false_positive")


@dataclass(frozen=True)
class IngestReport:
    run_id: uuid.UUID
    snapshot_id: uuid.UUID
    warnings: int
    linked: int  # warnings linked now; 0 when the run had been ingested before
    created: int  # new findings; the other linked warnings joined existing ones


class FindingStore:
    """Lookups and deterministic writes shared by ingestion and triage."""

    def __init__(self, session: Session, artifacts: FilesystemArtifactStore, rules: FindingRules) -> None:
        self._s = session
        self._artifacts = artifacts
        self._rules = rules
        self._repo = FindingRepository(session)
        self._contracts = ContractRepository(session)

    def ingest(self, run_id: uuid.UUID) -> IngestReport:
        """Normalize and deduplicate the warnings of one usable tool run. Repeating it changes nothing."""
        run = AnalysisRepository(self._s).run(run_id)
        if run is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "tool run not found")
        if run.status not in _USABLE_RUNS:
            raise SentinelError(ErrorClass.CONFLICT, f"a {run.status} run has no usable result")
        snapshot = self._snapshot(run.snapshot_id)
        self._repo.lock_contract(snapshot.contract_id)
        warnings = self._repo.warnings_of_run(run_id)
        done = self._repo.linked_warning_ids(run_id)
        pending = [w for w in warnings if w.id not in done]
        paths = {loc["path"] for w in pending if (loc := narrowest(w.locations)) is not None}
        files = self._files(snapshot.id, paths)
        index = {p: SourceIndex(text, solidity=snapshot.language == "solidity") for p, text in files.items()}
        known = {f.dedup_key: f for f in self._repo.of_snapshot(snapshot.id)}
        created: list[Finding] = []
        pairs: list[tuple[uuid.UUID, uuid.UUID]] = []
        for warning in pending:
            location = narrowest(warning.locations)
            place = None
            if location is not None and location["path"] in index:
                place = index[location["path"]].place(int(location["line_start"]), int(location["line_end"]))
            candidate = self._build(
                snapshot,
                self._rules.canonical(run.tool, warning.detector_id),
                warning.title,
                location if place else None,
                place,
                files,
                category=warning.category,
                # Without a usable place the tool's own text is the only identity; it never merges across tools.
                fallback=f"{run.tool}\n{warning.description}",
            )
            finding = known.get(candidate.dedup_key)
            if finding is None:
                finding = known[candidate.dedup_key] = candidate
                created.append(finding)
            pairs.append((warning.id, finding.id))
        self._repo.add_findings(created)
        self._repo.link_sources(pairs)
        if snapshot.supersedes_snapshot_id is not None:
            self._compare_versions(snapshot.supersedes_snapshot_id, snapshot.id)
        for newer in self._repo.next_snapshots(snapshot.id):
            self._compare_versions(snapshot.id, newer)
        self.refresh(snapshot.id)
        report = IngestReport(run_id, snapshot.id, len(warnings), len(pairs), len(created))
        if pairs:
            audit.record(
                self._s,
                actor_type="worker",
                actor_id=None,
                action="finding.ingested",
                object_type="tool_run",
                object_id=str(run_id),
                details={"linked": report.linked, "created": report.created},
            )
        return report

    def _build(
        self,
        snapshot: SourceSnapshot,
        rule_id: str,
        title: str,
        location: dict[str, Any] | None,
        place: Place | None,
        files: dict[str, str],
        *,
        category: str,
        fallback: str = "",
        origin: str = "tool",
        by: uuid.UUID | None = None,
    ) -> Finding:
        rule = self._rules.rules.get(rule_id)
        contract = place.contract if place else None
        function = place.function if place else None
        path = location["path"] if location else None
        text = place.text if place else fallback
        occurrence = place.occurrence if place else 0
        return Finding(
            id=uuid7(),
            contract_id=snapshot.contract_id,
            snapshot_id=snapshot.id,
            dedup_key=digest("finding/1", snapshot.contract_id, rule_id, path, contract, function, text, occurrence),
            code_key=digest("code/1", rule_id, function, text),
            origin=origin,
            created_by=by,
            rule_id=rule_id,
            category=rule.category if rule else category,
            taxonomy_refs=list(rule.taxonomy) if rule else [],
            title=title,
            path=path,
            line_start=int(location["line_start"]) if location else None,
            line_end=int(location["line_end"]) if location else None,
            contract_name=contract,
            function_name=function,
            excerpt=adapters.excerpt(files, [location]) if location else "",
            status="new",
            severity="unrated",
            confidence="unknown",
            confidence_by_analyst=False,
            exploitability="not_assessed",
            validation_state="NOT_VALIDATED",
            priority=0,
            priority_band="low",
            priority_reasons=[],
            rules_revision=self._rules.revision,
            revision=1,
        )

    def _compare_versions(self, old_id: uuid.UUID, new_id: uuid.UUID) -> None:
        """Link equal findings of two consecutive versions. A missing one counts only if its tools ran cleanly."""
        old = {f.dedup_key: f for f in self._repo.of_snapshot(old_id)}
        new = {f.dedup_key: f for f in self._repo.of_snapshot(new_id)}
        old_tools, new_tools = self._tools(old_id), self._tools(new_id)
        old_complete, new_complete = self._repo.complete_tools(old_id), self._repo.complete_tools(new_id)
        for key, finding in new.items():
            before = old.get(key)
            if before is not None:
                finding.predecessor_id, finding.version_state = before.id, "still_present"
            elif new_tools[finding.id] and new_tools[finding.id] <= old_complete:
                finding.version_state = "new_in_version"
        for key, finding in old.items():
            if key in new:
                finding.next_version_state = "still_present"
            elif old_tools[finding.id] and old_tools[finding.id] <= new_complete:
                finding.next_version_state = "not_seen_in_new_version"
        self._s.flush()
        self.refresh(old_id)
        self.refresh(new_id)

    def _tools(self, snapshot_id: uuid.UUID) -> dict[uuid.UUID, set[str]]:
        tools: dict[uuid.UUID, set[str]] = defaultdict(set)
        for finding_id, tool, _ in self._repo.snapshot_source_facts(snapshot_id):
            tools[finding_id].add(tool)
        return tools

    def refresh(self, snapshot_id: uuid.UUID) -> None:
        """Recompute tool confidence and review order of every finding of one source version."""
        snapshot = self._snapshot(snapshot_id)
        contract = self._contract(snapshot.contract_id)
        implementation = self._repo.is_current_implementation(contract.id)
        tools: dict[uuid.UUID, set[str]] = defaultdict(set)
        levels: dict[uuid.UUID, list[str]] = defaultdict(list)
        for finding_id, tool, confidence in self._repo.snapshot_source_facts(snapshot_id):
            tools[finding_id].add(tool)
            levels[finding_id].append(confidence)
        for finding in self._repo.of_snapshot(snapshot_id, lock=True):
            tool_level = normalized_confidence(levels[finding.id])
            if not finding.confidence_by_analyst:
                finding.confidence = tool_level
            before = self._repo.get(finding.predecessor_id) if finding.predecessor_id else None
            holds = {
                "several_tools": len(tools[finding.id]) > 1,
                "tool_confidence_high": tool_level == "high",
                "tool_confidence_low": tool_level == "low",
                "new_in_version": finding.version_state == "new_in_version",
                "live_code": contract.code_hash is not None,
                "current_implementation": implementation,
                "dependency_file": is_dependency(self._rules, finding.path),
                "old_version": contract.latest_snapshot_id != snapshot_id,
                "previously_dismissed": before is not None and before.status in DISMISSED,
            }
            result = prioritize(self._rules, finding.rule_id, {name for name, true in holds.items() if true})
            finding.priority, finding.priority_band = result.points, result.band
            finding.priority_reasons, finding.rules_revision = result.reasons, self._rules.revision
        self._s.flush()

    # --- lookups --------------------------------------------------------------------------------------------------
    def _snapshot(self, snapshot_id: uuid.UUID) -> SourceSnapshot:
        snapshot = self._contracts.snapshot(snapshot_id)
        if snapshot is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "snapshot not found")
        return snapshot

    def _contract(self, contract_id: uuid.UUID) -> Contract:
        contract = self._contracts.get(contract_id)
        if contract is None:  # pragma: no cover - foreign key
            raise SentinelError(ErrorClass.NOT_FOUND, "contract not found")
        return contract

    def _files(self, snapshot_id: uuid.UUID, paths: set[str]) -> dict[str, str]:
        return {
            f.path: self._artifacts.read(self._s, f.artifact_id).decode("utf-8")
            for f in self._contracts.files_of(snapshot_id)
            if f.path in paths
        }
