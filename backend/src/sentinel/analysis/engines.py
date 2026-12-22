"""Analysis engine status: what can run on this host, and why the rest cannot.

External analyzers compile and analyse untrusted project code (and some execute it), so they run only inside the
isolated runner. Without one they are reported as disabled even if an executable happens to be on PATH; the PATH lookup
is informational. With one, only its own pinned and checked tools count (ADR-045).
"""

from __future__ import annotations

import contextlib
import shutil
from dataclasses import dataclass
from enum import StrEnum

from sentinel.analysis.lexical import ENGINE_VERSION
from sentinel.analysis.process import limited_process_available
from sentinel.core.errors import SentinelError
from sentinel.sandbox import SandboxRunner
from sentinel.sandbox.toolchain import approved_compilers, solc_tool


class EngineStatus(StrEnum):
    AVAILABLE = "AVAILABLE"
    DISABLED_REQUIRES_ISOLATED_EXECUTION = "DISABLED_REQUIRES_ISOLATED_EXECUTION"
    NOT_INSTALLED = "NOT_INSTALLED"  # the isolated runner does not have the tool, or its files are not the pinned ones
    UNSUPPORTED_ON_HOST = "UNSUPPORTED_ON_HOST"  # reserved; not asserted without verification


@dataclass(frozen=True)
class EngineInfo:
    id: str
    name: str
    component_id: str
    execution: str  # limited_process | isolated_sandbox
    status: EngineStatus
    detail: str
    on_host_path: bool | None


_EXTERNAL: tuple[tuple[str, str, str, str], ...] = (
    ("slither", "Slither", "tool:slither", "slither"),
    ("solc", "Solidity compiler", "tool:solc", "solc"),
    ("forge", "Foundry forge", "tool:foundry", "forge"),
    ("echidna", "Echidna", "tool:echidna", "echidna"),
    ("medusa", "Medusa", "tool:medusa", "medusa"),
    ("mythril", "Mythril", "tool:mythril", "myth"),
    ("semgrep", "Semgrep CE", "tool:semgrep-ce", "semgrep"),
    ("wake", "Wake", "tool:wake", "wake"),
)


_USE = {
    "slither": "Only for source of a pinned solc release. Its output is an unvalidated warning.",
    "solc": "Started by Slither and Foundry only.",
    "forge": "Runs only the demonstration contracts of this project.",
}


def _further_compilers(sandbox: SandboxRunner) -> str:
    _, *further = approved_compilers()
    present = 0
    for release in further:
        with contextlib.suppress(SentinelError):
            sandbox.installed(solc_tool(release))
            present += 1
    return f" {present} of {len(further)} further releases are installed for Slither."


def engine_statuses(sandbox: SandboxRunner) -> list[EngineInfo]:
    sandbox_status = sandbox.runtime_status()
    available, reason = limited_process_available()
    engines = [
        EngineInfo(
            id="sentinel-lexical",
            name="Sentinel lexical Solidity scanner",
            component_id="internal:lexical-analyzer",
            execution="limited_process",
            status=EngineStatus.AVAILABLE if available else EngineStatus.UNSUPPORTED_ON_HOST,
            detail=f"version {ENGINE_VERSION}; text-only checks (pragma, SPDX, declarations, imports, constructs); "
            f"no compilation or execution; output is unvalidated. Process limits: {reason}",
            on_host_path=None,
        )
    ]
    for engine_id, name, component_id, executable in _EXTERNAL:
        on_path = shutil.which(executable) is not None
        if sandbox_status.available:
            try:
                version = sandbox.installed(executable)
            except SentinelError as exc:
                status, detail = EngineStatus.NOT_INSTALLED, exc.safe_message
            else:
                status = EngineStatus.AVAILABLE
                detail = f"version {version}, pinned; runs without network in the isolated runner. {_USE[engine_id]}"
                if engine_id == "solc":
                    detail += _further_compilers(sandbox)
        else:
            status = EngineStatus.DISABLED_REQUIRES_ISOLATED_EXECUTION
            detail = f"runs only in the isolated execution tier; sandbox: {sandbox_status.reason}. " + (
                "An executable is on the host PATH but is never run on the host." if on_path else "Not on host PATH."
            )
        engines.append(EngineInfo(engine_id, name, component_id, "isolated_sandbox", status, detail, on_path))
    return engines
