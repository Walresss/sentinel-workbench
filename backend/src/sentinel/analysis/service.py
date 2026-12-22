"""Analysis runs over stored source snapshots (ADR-039).

Every run is recorded, including the ones that could not start. A ``tool_run`` names the snapshot and its bundle hash,
the tool version, the isolation used, the limits and the outcome; the raw output is kept as a bounded, redacted
artifact. Warnings are only ever created from output that was parsed successfully.
"""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from sentinel.analysis import adapters
from sentinel.analysis.lexical import ENGINE_ID, ENGINE_VERSION
from sentinel.analysis.process import (
    ISOLATION,
    SOURCE_ROOT,
    Limits,
    ProcessResult,
    limited_process_available,
    run_python,
)
from sentinel.audit import service as audit
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.logging import redact
from sentinel.db.models import Contract, SourceSnapshot, ToolFinding, ToolRun
from sentinel.db.repositories import AnalysisRepository, ContractRepository, Page
from sentinel.db.session import transaction
from sentinel.sandbox.runner import SandboxRunner

BUILTIN_PROFILE = "builtin-lexical"
EXTERNAL_PROFILE = "analyze"
ENGINES = (ENGINE_ID, adapters.SLITHER)
CHILD_CODE = "from sentinel.analysis.child import main; main()"
DEFAULT_LIMITS = Limits()
_JSON = "application/json"


@dataclass(frozen=True)
class RunOutcome:
    run_id: uuid.UUID
    status: str
    reused: bool
    warnings: int
    reason: str
    error_class: ErrorClass | None = None


def redacted(value: Any) -> Any:
    """Mask credentials and host paths in every string of a parsed tool document."""
    if isinstance(value, str):
        for path in (str(SOURCE_ROOT), tempfile.gettempdir(), str(Path.home())):
            value = value.replace(path, "[host path]").replace(path.replace(os.sep, "/"), "[host path]")
        return redact(value)
    if isinstance(value, list):
        return [redacted(v) for v in value]
    if isinstance(value, dict):
        return {str(k): redacted(v) for k, v in value.items()}
    return value


class AnalysisService:
    def __init__(self, session: Session, artifacts: FilesystemArtifactStore) -> None:
        self._s = session
        self._artifacts = artifacts
        self._repo = AnalysisRepository(session)
        self._contracts = ContractRepository(session)

    # --- read models ----------------------------------------------------------------------------------------------
    def run(self, run_id: uuid.UUID) -> ToolRun:
        row = self._repo.run(run_id)
        if row is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "tool run not found")
        return row

    def runs(self, snapshot_id: uuid.UUID) -> list[ToolRun]:
        self.snapshot(snapshot_id)
        return self._repo.runs_of_snapshot(snapshot_id)

    def page(self, **filters: Any) -> Page[tuple[ToolRun, Contract]]:
        return self._repo.runs_page(**filters)

    def warnings(self, run_id: uuid.UUID, *, limit: int, cursor: uuid.UUID | None) -> Page[ToolFinding]:
        return self._repo.warnings(self.run(run_id).id, limit=limit, cursor=cursor)

    def raw_output(self, run_id: uuid.UUID) -> bytes:
        row = self.run(run_id)
        if row.stdout_artifact_id is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "this run has no stored output")
        return self._artifacts.read(self._s, row.stdout_artifact_id)

    def snapshot(self, snapshot_id: uuid.UUID) -> SourceSnapshot:
        snapshot = self._contracts.snapshot(snapshot_id)
        if snapshot is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "snapshot not found")
        return snapshot

    def files(self, snapshot_id: uuid.UUID) -> dict[str, str]:
        """Snapshot content; every file is checked against its stored SHA-256 by the artifact store."""
        self.snapshot(snapshot_id)
        return {
            f.path: self._artifacts.read(self._s, f.artifact_id).decode("utf-8")
            for f in self._contracts.files_of(snapshot_id)
        }

    # --- recording ------------------------------------------------------------------------------------------------
    def record_unavailable(
        self,
        snapshot_id: uuid.UUID,
        engine: str,
        *,
        job_id: uuid.UUID,
        usage_mode: str,
        reason: str,
        error_class: ErrorClass = ErrorClass.SANDBOX_UNAVAILABLE,
    ) -> ToolRun:
        """The requested tool cannot run here: say so in the run history instead of leaving a gap."""
        snapshot = self.snapshot(snapshot_id)
        now = datetime.now(UTC)
        return self._repo.add_run(
            {
                "job_id": job_id,
                "snapshot_id": snapshot_id,
                "profile_id": EXTERNAL_PROFILE,
                "tool": engine,
                "tool_version": None,
                "argv": [],
                "status": "TOOL_UNAVAILABLE",
                "error_class": error_class.value,
                "status_reason": reason[:500],
                "isolation": "none",
                "limits": {},
                "input_bundle_sha256": snapshot.bundle_sha256,
                "usage_mode": usage_mode,
                "started_at": now,
                "finished_at": now,
            }
        )

    def start(
        self, snapshot_id: uuid.UUID, *, job_id: uuid.UUID, usage_mode: str, tool: str, version: str, profile: str,
        argv: Sequence[str], isolation: str, limits: dict[str, Any], image_digest: str | None = None,
    ) -> tuple[ToolRun, bool]:  # fmt: skip
        """(run, reused): a completed run of the same tool version over the same immutable snapshot is reused."""
        snapshot = self.snapshot(snapshot_id)
        for row in self._repo.runs_of_job(job_id):
            if row.status == "RUNNING":  # an earlier attempt of this job died without recording its end
                row.status, row.finished_at = "FAILED", datetime.now(UTC)
                row.status_reason = "the worker stopped before this attempt finished"
        done = self._repo.completed_run(snapshot_id, tool, version, profile, image_digest)
        if done is not None:
            return done, True
        run = self._repo.add_run(
            {
                "job_id": job_id,
                "snapshot_id": snapshot_id,
                "profile_id": profile,
                "tool": tool,
                "tool_version": version,
                "image_digest": image_digest,
                "argv": list(argv),
                "status": "RUNNING",
                "status_reason": "",
                "isolation": isolation,
                "limits": limits,
                "input_bundle_sha256": snapshot.bundle_sha256,
                "usage_mode": usage_mode,
                "started_at": datetime.now(UTC),
            }
        )
        return run, False

    def conclude(
        self, run_id: uuid.UUID, result: ProcessResult | None, files: dict[str, str], error: SentinelError | None
    ) -> RunOutcome:
        row = self.finish(run_id, result, files, error.safe_message if error else "")
        if error is not None:
            row.error_class = error.error_class.value
        error_class = ErrorClass(row.error_class) if row.error_class else None
        return RunOutcome(row.id, row.status, False, row.finding_count, row.status_reason, error_class)

    def finish(self, run_id: uuid.UUID, result: ProcessResult | None, files: dict[str, str], error: str) -> ToolRun:
        run = self.run(run_id)
        run.finished_at = datetime.now(UTC)
        if result is None:
            run.status, run.status_reason, run.error_class = "FAILED", error[:500], ErrorClass.TRANSIENT.value
            return run
        run.exit_code, run.duration_ms = result.exit_code, result.duration_ms
        run.cpu_seconds, run.max_rss_bytes = result.cpu_seconds, result.peak_memory_bytes
        run.output_truncated = result.output_truncated
        if result.stderr:
            text = redacted(result.stderr.decode("utf-8", "replace"))
            run.stderr_artifact_id = self._put(text.encode(), "text/plain; charset=utf-8")
        status, reason, error_class = _failure(result)
        slither = run.tool == adapters.SLITHER
        if slither and result.exit_code:
            reason = adapters.slither_error(result.stdout) or reason
        if status is None:
            try:
                parse = adapters.parse_slither if slither else adapters.parse_lexical
                parsed = parse(result.stdout, set(files))
                document = redacted(json.loads(result.stdout))
            except SentinelError as exc:
                status, reason, error_class = "FAILED", exc.safe_message, exc.error_class
            else:
                run.stdout_artifact_id = self._put(json.dumps(document, sort_keys=True).encode(), _JSON)
                self._store_warnings(run, parsed.warnings, files)
                status = "COMPLETED_WITH_ERRORS" if parsed.problems else "COMPLETED"
                reason = "; ".join(parsed.problems)
        run.status, run.status_reason = status, reason[:500]
        run.error_class = error_class.value if error_class else None
        audit.record(
            self._s,
            actor_type="worker",
            actor_id=None,
            action="analysis.run_finished",
            object_type="tool_run",
            object_id=str(run.id),
            details={"tool": run.tool, "status": run.status, "warnings": run.finding_count},
        )
        return run

    def _put(self, data: bytes, media_type: str) -> uuid.UUID:
        return self._artifacts.put(self._s, data, media_type, max_bytes=DEFAULT_LIMITS.output_bytes * 2).id

    def _store_warnings(self, run: ToolRun, warnings: list[adapters.ToolWarning], files: dict[str, str]) -> None:
        seen: dict[tuple[str, str, str], int] = {}
        rows = []
        for warning in warnings:
            text = adapters.excerpt(files, warning.locations)
            path = warning.locations[0]["path"] if warning.locations else ""
            key = (warning.detector_id, path, " ".join(text.split()))
            seen[key] = seen.get(key, 0) + 1
            rows.append(
                {
                    "tool_run_id": run.id,
                    "detector_id": warning.detector_id,
                    "category": warning.category,
                    "title": warning.title[:200],
                    "description": warning.description,
                    "tool_severity": warning.tool_severity,
                    "tool_confidence": warning.tool_confidence,
                    "locations": warning.locations,
                    "excerpt": text,
                    "fingerprint": adapters.fingerprint(run.tool, warning, text, seen[key]),
                    "raw": redacted(warning.raw),
                }
            )
        self._repo.add_warnings(rows)
        run.finding_count = len(rows)


def _failure(result: ProcessResult) -> tuple[str | None, str, ErrorClass | None]:
    if result.cancelled:
        return "CANCELLED", "cancelled while running", None
    if result.timed_out:
        return "TIMED_OUT", "the analyzer exceeded its time limit and was stopped", ErrorClass.TIMED_OUT
    if result.output_truncated:
        return "FAILED", "the analyzer exceeded its output limit and was stopped", ErrorClass.PERMANENT
    if result.exit_code != 0:
        return "FAILED", f"the analyzer stopped with exit code {result.exit_code}", ErrorClass.PERMANENT
    return None, "", None


def run_builtin(
    factory: sessionmaker[Session],
    artifacts: FilesystemArtifactStore,
    snapshot_id: uuid.UUID,
    *,
    job_id: uuid.UUID,
    usage_mode: str,
    limits: Limits = DEFAULT_LIMITS,
    should_abort: Callable[[], bool] = lambda: False,
    code: str = CHILD_CODE,
) -> RunOutcome:
    """Analyze one snapshot with the built-in engine: record the start, run without a transaction, record the end."""
    with transaction(factory) as session:
        service = AnalysisService(session, artifacts)
        run, reused = service.start(
            snapshot_id, job_id=job_id, usage_mode=usage_mode, tool=ENGINE_ID, version=ENGINE_VERSION,
            profile=BUILTIN_PROFILE, argv=["python", "-I", "-S", "-c", CHILD_CODE], isolation=ISOLATION,
            limits=limits.as_dict(),
        )  # fmt: skip
        if reused:
            return RunOutcome(run.id, run.status, True, run.finding_count, run.status_reason)
        run_id, files = run.id, service.files(snapshot_id)
    request = json.dumps({"op": "analyze", "files": sorted(files.items())}).encode()
    result: ProcessResult | None = None
    error: SentinelError | None = None
    try:
        result = run_python(code, request, limits, should_abort=should_abort)
    except SentinelError as exc:
        error = exc
    with transaction(factory) as session:
        return AnalysisService(session, artifacts).conclude(run_id, result, files, error)


def engine_health(engine: str, sandbox: SandboxRunner) -> dict[str, Any]:
    """Really ask the tool for its version. An engine that cannot run reports why; nothing is assumed."""
    if engine not in ENGINES:
        raise SentinelError(ErrorClass.NOT_FOUND, f"unknown analysis engine {engine!r}")
    base: dict[str, Any] = {"engine": engine, "available": False, "version": None}
    try:
        if engine == adapters.SLITHER:
            return {**base, "available": True, "version": adapters.detect_slither(sandbox)}
        available, reason = limited_process_available()
        if not available:
            return {**base, "reason": reason}
        result = run_python(CHILD_CODE, b'{"op": "version"}', Limits(wall_seconds=20, cpu_seconds=10))
        status, why, _ = _failure(result)
        if status is not None:
            return {**base, "reason": why}
        version = json.loads(result.stdout)["engine_version"]
        return {**base, "available": version == ENGINE_VERSION, "version": version, "reason": reason,
                "duration_ms": result.duration_ms}  # fmt: skip
    except SentinelError as exc:
        return {**base, "reason": f"{exc.error_class.value}: {exc.safe_message}"}
