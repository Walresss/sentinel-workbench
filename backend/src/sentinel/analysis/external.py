"""Slither over one stored snapshot, in the isolated runner (ADR-045).

Slither compiles the snapshot with a pinned release of solc and reads the result; no code of the snapshot is executed.
The input holds the stored files only. Nothing is fetched; settings that do not change the compiled code are dropped.
"""

from __future__ import annotations

import json
import tempfile
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from sentinel.analysis.adapters import SLITHER, detect_slither, slither_command
from sentinel.analysis.compilers import choose, number, recorded
from sentinel.analysis.process import ProcessResult
from sentinel.analysis.service import EXTERNAL_PROFILE, AnalysisService, RunOutcome
from sentinel.contracts.sources import write_files
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import SourceSnapshot
from sentinel.db.session import transaction
from sentinel.sandbox.argv import ArgvProfile
from sentinel.sandbox.runner import SandboxResult, SandboxRunner, SandboxSpec
from sentinel.sandbox.toolchain import approved_compilers, solc_tool

LIMITS: dict[str, Any] = {"timeout_s": 600, "cpus": 2.0, "memory_mb": 4096, "pids": 32, "work_tmpfs_mb": 256}
_SETTINGS = ("optimizer", "evmVersion", "viaIR", "remappings", "libraries")


def compiler_for(snapshot: SourceSnapshot) -> str:
    """The pinned release of solc for this source. Raises TOOL_UNAVAILABLE with the reason if there is none."""
    preferred, *_ = releases = approved_compilers()
    first, *_, last = sorted(releases, key=number)
    approved = f"Slither is approved for solc {first} to {last}"
    if snapshot.compiler_version:
        release = recorded(snapshot.compiler_version)
        if release in releases:
            return release
        # With another compiler the result would describe other code than the one that was deployed.
        shown = snapshot.compiler_version[:60]
        raise SentinelError(ErrorClass.TOOL_UNAVAILABLE, f"the source was compiled with solc {shown}; {approved}")
    files = (snapshot.dependency_graph or {}).get("files") or {}
    fitting = choose((f["pragma"] for f in files.values() if f.get("pragma")), releases, preferred)
    if fitting is None:
        raise SentinelError(ErrorClass.TOOL_UNAVAILABLE, f"no compiler fits all pragma lines of the source; {approved}")
    return fitting


def command_for(snapshot: SourceSnapshot) -> tuple[str, ...]:
    release = compiler_for(snapshot)
    return slither_command(None if release == approved_compilers()[0] else release)


def not_runnable(sandbox: SandboxRunner, snapshot: SourceSnapshot) -> tuple[ErrorClass, str] | None:
    """Why Slither cannot analyse this snapshot on this host, if so."""
    status = sandbox.runtime_status()
    if not status.available:
        return ErrorClass.SANDBOX_UNAVAILABLE, status.reason
    try:
        sandbox.installed(SLITHER)
        if snapshot.language != "solidity":
            return ErrorClass.TOOL_UNAVAILABLE, "Slither is set up for Solidity source only"
        release = compiler_for(snapshot)
        sandbox.installed("solc" if release == approved_compilers()[0] else solc_tool(release))
    except SentinelError as exc:
        return exc.error_class, exc.safe_message
    return None


def write_input(files: dict[str, str], settings: dict[str, Any], directory: Path) -> None:
    """``standard-input.json`` for the compiler and the same files under ``src`` for Slither's line numbers."""
    write_files(files, directory / "src")
    document = {
        "language": "Solidity",
        "sources": {path: {"content": text} for path, text in files.items()},
        "settings": {name: settings[name] for name in _SETTINGS if name in settings},
    }
    (directory / "standard-input.json").write_text(json.dumps(document), encoding="utf-8")


def run_slither(
    factory: sessionmaker[Session],
    artifacts: FilesystemArtifactStore,
    snapshot_id: uuid.UUID,
    *,
    job_id: uuid.UUID,
    usage_mode: str,
    sandbox: SandboxRunner,
    should_abort: Callable[[], bool] = lambda: False,
) -> RunOutcome:
    """Record the start, run without a transaction, record the end. A finished run of the same tools is reused."""
    with transaction(factory) as session:
        service = AnalysisService(session, artifacts)
        snapshot = service.snapshot(snapshot_id)
        refused = not_runnable(sandbox, snapshot)
        if refused is not None:
            run = service.record_unavailable(
                snapshot_id, SLITHER, job_id=job_id, usage_mode=usage_mode, reason=refused[1], error_class=refused[0]
            )
            return RunOutcome(run.id, run.status, False, 0, run.status_reason, refused[0])
        settings, files = dict(snapshot.compiler_settings), service.files(snapshot_id)
        command = command_for(snapshot)
    digest = sandbox.image_digest(command[0])
    version = detect_slither(sandbox)
    with transaction(factory) as session:
        run, reused = AnalysisService(session, artifacts).start(
            snapshot_id, job_id=job_id, usage_mode=usage_mode, tool=SLITHER, version=version, profile=EXTERNAL_PROFILE,
            argv=command, isolation=isolation(sandbox), limits=LIMITS, image_digest=digest,
        )  # fmt: skip
        if reused:
            return RunOutcome(run.id, run.status, True, run.finding_count, run.status_reason)
        run_id = run.id
    result: ProcessResult | None = None
    error: SentinelError | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="sentinel-analysis-") as directory:
            write_input(files, settings, Path(directory))
            spec = SandboxSpec(profile_id="analyze", image_digest=str(digest), argv=command, **LIMITS)
            profile = ArgvProfile.exact("analyze", command)
            result = _observed(sandbox.run(spec, profile, input_dir=Path(directory), should_abort=should_abort))
    except SentinelError as exc:
        error = exc
    with transaction(factory) as session:
        return AnalysisService(session, artifacts).conclude(run_id, result, files, error)


def isolation(sandbox: SandboxRunner) -> str:
    return "appcontainer" if sandbox.runtime_status().runtime == "appcontainer" else "container"


def _observed(result: SandboxResult) -> ProcessResult:
    if not result.network_isolated or not result.environment_removed:
        raise SentinelError(ErrorClass.PERMANENT, "the isolation or the cleanup was not confirmed; result discarded")
    return ProcessResult(
        exit_code=result.exit_code,
        stdout=result.stdout,
        stderr=result.stderr,
        timed_out=result.timed_out,
        cancelled=result.cancelled,
        output_truncated=result.output_truncated,
        duration_ms=int((result.finished_at - result.started_at).total_seconds() * 1000),
        cpu_seconds=result.cpu_seconds or 0.0,
        peak_memory_bytes=result.peak_memory_bytes or 0,
    )
