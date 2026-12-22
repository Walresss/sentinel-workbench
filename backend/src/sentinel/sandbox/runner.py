"""Sandbox runner interface and the disabled implementation.

``DisabledSandboxRunner`` never starts a process and never reports success: every ``run`` raises
``SANDBOX_UNAVAILABLE``. It is the default. On Windows, ``appcontainer`` runs three pinned tools in an AppContainer
(ADR-045). The Podman/Docker backends are not implemented; selecting them yields a
disabled runner whose reason says so.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from sentinel.core.config import REPO_ROOT, Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.platform import IS_WINDOWS
from sentinel.sandbox.argv import ArgvProfile, validate_argv


class SandboxSpec(BaseModel):
    """One command in a fresh container. The caller's input directory is mounted read-only at ``/input``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    profile_id: Literal["unpack", "compile-match", "analyze", "validate"]
    image_digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    argv: tuple[str, ...] = Field(min_length=1, max_length=64)
    work_tmpfs_mb: int = Field(ge=16, le=4096)
    cpus: float = Field(gt=0, le=8)
    memory_mb: int = Field(ge=64, le=16384)
    pids: int = Field(ge=8, le=4096)
    timeout_s: int = Field(ge=1, le=3600)
    network: Literal["none"] = "none"  # no other value is representable
    env: dict[str, str] = Field(default_factory=dict)
    output_files: tuple[str, ...] = ()


class SandboxResult(BaseModel):
    """What a runner observed. Streams are raw and size-limited; the caller redacts them before storing."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    exit_code: int | None
    timed_out: bool = False
    cancelled: bool = False
    output_truncated: bool = False
    stdout: bytes = b""
    stderr: bytes = b""
    outputs: dict[str, bytes] = Field(default_factory=dict)
    network_isolated: bool  # checked on the started container, not copied from the request
    environment_removed: bool  # container and its /work no longer exist
    cpu_seconds: float | None = None
    peak_memory_bytes: int | None = None
    started_at: datetime
    finished_at: datetime


class RuntimeStatus(BaseModel):
    model_config = ConfigDict(frozen=True)

    runtime: str
    available: bool
    reason: str
    host_platform: str


class SandboxRunner(Protocol):
    def runtime_status(self) -> RuntimeStatus: ...

    def image_digest(self, executable: str) -> str | None:
        """What identifies the tools behind a command, if the runner itself pins them."""
        ...

    def installed(self, executable: str) -> str:
        """Version of a pinned tool whose files were checked; raises TOOL_UNAVAILABLE with the reason otherwise."""
        ...

    def run(
        self,
        spec: SandboxSpec,
        profile: ArgvProfile,
        *,
        input_dir: Path | None = None,
        should_abort: Callable[[], bool] = lambda: False,
    ) -> SandboxResult:
        """Run one allowlisted command. Must enforce every limit, poll ``should_abort`` and always clean up."""
        ...


class DisabledSandboxRunner:
    def __init__(self, *, runtime: str, reason: str) -> None:
        self._status = RuntimeStatus(
            runtime=runtime,
            available=False,
            reason=reason,
            host_platform="windows" if IS_WINDOWS else "posix",
        )

    def runtime_status(self) -> RuntimeStatus:
        return self._status

    def image_digest(self, executable: str) -> str | None:
        return None

    def installed(self, executable: str) -> str:
        raise SentinelError(ErrorClass.TOOL_UNAVAILABLE, f"{executable}: no isolated tools on this tier")

    def run(
        self,
        spec: SandboxSpec,
        profile: ArgvProfile,
        *,
        input_dir: Path | None = None,
        should_abort: Callable[[], bool] = lambda: False,
    ) -> SandboxResult:
        # Validate first so callers get the same INVALID_INPUT errors on every tier, then refuse.
        validate_argv(profile, spec.argv)
        raise SentinelError(ErrorClass.SANDBOX_UNAVAILABLE, f"isolated execution unavailable: {self._status.reason}")


def build_sandbox_runner(settings: Settings) -> SandboxRunner:
    if settings.sandbox_runtime == "disabled":
        reason = (
            "disabled on the Windows development tier: untrusted code is never executed on the host (ADR-034)"
            if IS_WINDOWS
            else "disabled by configuration (SENTINEL_SANDBOX_RUNTIME=disabled)"
        )
        return DisabledSandboxRunner(runtime="disabled", reason=reason)
    if settings.sandbox_runtime == "appcontainer" and settings.sandbox_dir is not None:
        from sentinel.sandbox.appcontainer import AppContainerRunner  # needs the names above

        return AppContainerRunner(settings.sandbox_dir, protected=_protected(settings, settings.sandbox_dir))
    return DisabledSandboxRunner(
        runtime=settings.sandbox_runtime,
        reason=f"the {settings.sandbox_runtime} backend is not implemented yet (Linux isolated tier T2)",
    )


def _protected(settings: Settings, sandbox_dir: Path) -> dict[str, Path]:
    """What the self-check tries to open from inside, besides a file made for the test and the user's folder."""
    paths = {
        "repository": REPO_ROOT,
        ".env": REPO_ROOT / ".env",
        ".git": REPO_ROOT / ".git",
        "artifacts": settings.artifact_root,
        "provider secrets": settings.secrets_dir,
    }
    beside = [path for path in sorted(sandbox_dir.parent.glob("*")) if path.is_dir() and path != sandbox_dir]
    paths |= {f"beside the sandbox: {path.name}": path for path in beside[:50]}  # database files, backups
    return {name: path for name, path in paths.items() if path is not None}
