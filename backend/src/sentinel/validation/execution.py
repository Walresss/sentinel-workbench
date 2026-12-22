"""Execution of one test project in the isolated runner, with limits, cancellation and cleanup (ADR-041).

No database access here. A failed run is not an exception: the returned ``Execution`` says what happened, including
"nothing ran, because this host has no isolated tier".
"""

from __future__ import annotations

import logging
import shutil
import tempfile
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sentinel.core.errors import BLOCKING, ErrorClass, SentinelError
from sentinel.sandbox.runner import SandboxResult, SandboxRunner, SandboxSpec
from sentinel.validation.framework import FOUNDRY, Command, TestCase, TestFramework, Verdict, interpret, stopped
from sentinel.validation.project import Project, write_project

logger = logging.getLogger("sentinel.validation")
TMP_PREFIX = "sentinel-validation-"
VERSION_TIMEOUT_S = 30
APPCONTAINER = "appcontainer"
OWNED_ONLY = "on this computer only the demonstration contracts of this project may be executed (ADR-045)"
# How forge finds the pinned compiler and its scratch folders in the AppContainer. The project file stays the same.
APPCONTAINER_ENV = {
    "FOUNDRY_SOLC": "/tools/foundry/solc.cmd",
    "FOUNDRY_OUT": "/work/out",
    "FOUNDRY_CACHE_PATH": "/work/cache",
}
NO_IMAGE = "no reviewed validation image is configured for the isolated tier (SENTINEL_VALIDATION_IMAGE_DIGEST)"
_LEFTOVER_AGE_S = 24 * 3600


@dataclass(frozen=True)
class RunLimits:
    """Per container. The version query uses the same limits with a short timeout."""

    timeout_s: int = 600
    cpus: float = 2.0
    memory_mb: int = 4096
    pids: int = 512
    work_tmpfs_mb: int = 1024

    def as_dict(self) -> dict[str, Any]:
        return dict(vars(self))


LIMITS = RunLimits()


@dataclass
class Execution:
    """What happened in the isolated runner, filled while it happens."""

    verdict: Verdict = field(default_factory=lambda: Verdict("ERROR", "not finished"))
    framework_version: str | None = None
    image_digest: str | None = None
    runtime: str = "none"
    env: dict[str, str] = field(default_factory=dict)  # set for the commands, besides what the runner itself sets
    runs: list[tuple[Command, SandboxResult]] = field(default_factory=list)
    cases: list[TestCase] = field(default_factory=list)

    @property
    def isolated(self) -> bool:
        return bool(self.runs) and all(r.network_isolated for _, r in self.runs)

    @property
    def isolation(self) -> str:
        if not self.isolated:
            return "none"
        return APPCONTAINER if self.runtime == APPCONTAINER else "container"


def sweep_leftovers(root: Path, older_than_s: float) -> int:
    """Remove input directories of runs whose worker died. Only directories with our own prefix are touched."""
    removed = 0
    for path in root.glob(f"{TMP_PREFIX}*"):
        try:
            if path.is_dir() and not path.is_symlink() and time.time() - path.stat().st_mtime > older_than_s:
                shutil.rmtree(path)
                removed += 1
        except OSError as exc:
            logger.warning("a leftover validation directory was not removed", extra={"error": type(exc).__name__})
    return removed


def tools_digest(sandbox: SandboxRunner, configured: str | None) -> str | None:
    """What identifies the tools of a run: the ones the runner itself pins, else the configured image."""
    try:
        return sandbox.image_digest("forge") or configured
    except SentinelError:  # the list of pinned tools is not readable; the status of the runner says so
        return None


def unavailable(
    sandbox: SandboxRunner, image_digest: str | None, *, owned: bool, compiler: str | None = None
) -> tuple[ErrorClass, str] | None:
    """Why this cannot run on this host, if so. ``owned``: the code is a demonstration contract of this project."""
    status = sandbox.runtime_status()
    if not status.available:
        return ErrorClass.SANDBOX_UNAVAILABLE, status.reason
    if image_digest is None:
        return ErrorClass.TOOL_UNAVAILABLE, NO_IMAGE
    if status.runtime == APPCONTAINER:
        if not owned:
            return ErrorClass.SANDBOX_UNAVAILABLE, OWNED_ONLY
        try:
            sandbox.installed("forge")
            pinned = sandbox.installed("solc")
        except SentinelError as exc:
            return exc.error_class, exc.safe_message
        if compiler not in (None, pinned):
            return ErrorClass.TOOL_UNAVAILABLE, f"needs solc {compiler}; only solc {pinned} is approved"
    return None


def execute(
    project: Project,
    *,
    sandbox: SandboxRunner,
    image_digest: str | None,
    framework: TestFramework = FOUNDRY,
    should_abort: Callable[[], bool] = lambda: False,
    limits: RunLimits = LIMITS,
    owned: Collection[Project] = (),
) -> Execution:
    """``owned``: the demonstration projects, freshly loaded and checked. The AppContainer runs nothing else, whatever
    the request says: the whole project is compared, not its name."""
    runtime = sandbox.runtime_status().runtime
    env = dict(APPCONTAINER_ENV) if runtime == APPCONTAINER else {}
    execution = Execution(image_digest=image_digest, runtime=runtime, env=env)
    try:
        reason = unavailable(sandbox, image_digest, owned=project in owned, compiler=project.compiler_version)
        if reason is not None:
            raise SentinelError(*reason)
        execution.verdict = _run(execution, project, sandbox, framework, should_abort, limits)
    except SentinelError as exc:
        result = "BLOCKED" if exc.error_class in (*BLOCKING, ErrorClass.TOOL_UNAVAILABLE) else "ERROR"
        execution.verdict = Verdict(result, f"{exc.error_class.value}: {exc.safe_message}")
    except Exception as exc:  # the run must end with a recorded result
        logger.exception("validation run failed")
        execution.verdict = Verdict("ERROR", f"unexpected {type(exc).__name__} in the engine (see worker log)")
    return execution


def _run(
    execution: Execution,
    project: Project,
    sandbox: SandboxRunner,
    framework: TestFramework,
    should_abort: Callable[[], bool],
    limits: RunLimits,
) -> Verdict:
    temp_root = Path(tempfile.gettempdir())
    sweep_leftovers(temp_root, _LEFTOVER_AGE_S)

    def run(command: Command, timeout_s: int, input_dir: Path | None) -> SandboxResult:
        spec = SandboxSpec.model_validate(
            {
                "profile_id": "validate",
                "image_digest": execution.image_digest,
                "argv": command.argv,
                **limits.as_dict(),
                "timeout_s": timeout_s,
                "env": execution.env,
            }
        )
        result = sandbox.run(spec, command.profile, input_dir=input_dir, should_abort=should_abort)
        execution.runs.append((command, result))
        return result

    cancelled = Verdict("CANCELLED", "cancelled before the test started")
    if should_abort():
        return cancelled
    version = run(framework.version_command, VERSION_TIMEOUT_S, None)
    if (verdict := stopped(version)) is not None:
        return verdict
    if version.exit_code != 0:
        return Verdict("ERROR", f"the version query ended with exit code {version.exit_code}")
    execution.framework_version = framework.check_version(version.stdout)
    if should_abort():
        return cancelled
    with tempfile.TemporaryDirectory(prefix=TMP_PREFIX, dir=temp_root) as directory:
        write_project(project, Path(directory))
        result = run(framework.test_command, limits.timeout_s, Path(directory))
    if (verdict := stopped(result)) is not None:
        return verdict
    execution.cases = framework.parse(result.stdout)
    return interpret(execution.cases, result.exit_code)


def framework_health(
    sandbox: SandboxRunner, image_digest: str | None, framework: TestFramework = FOUNDRY
) -> dict[str, Any]:
    """Whether a validation could run on this host now, and why not. Asks; never assumes."""
    reason = unavailable(sandbox, image_digest, owned=True)
    targets = unavailable(sandbox, image_digest, owned=False)
    return {
        "framework": framework.name,
        "pinned_version": framework.pinned_version,
        "image_digest": image_digest,
        "available": reason is None,
        "reason": f"{reason[0].value}: {reason[1]}" if reason else "configured; the version is checked at every run",
        "targets_available": targets is None,
        "targets_reason": f"{targets[0].value}: {targets[1]}" if targets else "needs approved programme rules",
        "network": "none",
        "broadcast": False,
    }
