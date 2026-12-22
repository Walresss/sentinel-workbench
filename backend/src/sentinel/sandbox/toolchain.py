"""The local tools that the AppContainer runner may start (ADR-045).

``config/toolchain.lock.yaml`` pins every tool: version, where it came from, the checksum of each download and one
digest over all installed files. The tools live outside the repository in ``<sandbox dir>/tools``; nothing is installed
for the user or added to PATH. Before a run every file of the tools it needs is hashed again. A missing, changed or
additional file means that the tool does not run.
"""

from __future__ import annotations

import hashlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from sentinel.core.errors import ErrorClass, SentinelError

LOCK_FILE = Path(__file__).resolve().parents[4] / "config" / "toolchain.lock.yaml"
_SHA256 = r"^[0-9a-f]{64}$"


class Download(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    url: str = Field(pattern=r"^https://[a-z0-9.\-]+/\S+$")
    sha256: str = Field(pattern=_SHA256)
    published_by: str  # where the publisher states this checksum
    # "all": every file of the archive; a list: these files only; a name: the download itself is stored as this file
    unpack: Literal["all"] | tuple[str, ...] | str
    into: str = ""  # folder below the tool


class LockedTool(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: str
    license: str
    downloads: tuple[Download, ...]
    digest: str = Field(pattern=_SHA256)  # over all installed files


class ToolchainLock(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: int
    tools: dict[str, LockedTool]


@dataclass(frozen=True)
class Command:
    """How a name in a sandbox profile is started: files below ``tools`` plus fixed arguments that come first."""

    program: str
    arguments: tuple[str, ...]
    needs: tuple[str, ...]  # tools whose files are verified before the start; the first one gives the version
    # Python needs this to load its libraries, and Foundry to start the compiler: read the settings of the computer that
    # every local account can read. The registry of the user stays closed, because the user is disabled in the token.
    registry: bool = False


# ``{tools}`` stands for the tools folder. Nothing outside this table can be started.
COMMANDS: dict[str, Command] = {
    "solc": Command("solc/solc.exe", (), ("solc",)),
    "slither": Command(
        "python/python.exe",
        ("-I", "-S", "-B", "-X", "utf8", "{tools}/slither/start.py"),
        ("slither", "python", "solc"),
        registry=True,
    ),
    "forge": Command("foundry/forge.exe", (), ("foundry", "solc"), registry=True),
}


def load_lock(path: Path = LOCK_FILE) -> ToolchainLock:
    try:
        return ToolchainLock.model_validate(yaml.safe_load(path.read_text("utf-8")))
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise SentinelError(
            ErrorClass.TOOL_UNAVAILABLE, f"the list of pinned tools cannot be read ({type(exc).__name__})"
        ) from None


def _hash(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def folder_digest(folder: Path) -> str:
    """One value for the names and contents of all files in ``folder``. Links are refused."""
    files: list[Path] = []
    for parent, directories, names in folder.walk():
        entries = [parent / name for name in (*directories, *names)]
        if any(entry.is_symlink() or entry.is_junction() for entry in entries):
            raise SentinelError(ErrorClass.TOOL_UNAVAILABLE, f"{folder.name}: the tool folder contains a link")
        files.extend(parent / name for name in names)
    with ThreadPoolExecutor(8) as pool:
        hashes = dict(zip(files, pool.map(_hash, files), strict=True))
    lines = sorted(f"{PurePosixPath(path.relative_to(folder)).as_posix()}\0{value}\n" for path, value in hashes.items())
    return hashlib.sha256("".join(lines).encode()).hexdigest()


class Toolchain:
    def __init__(self, sandbox_dir: Path, lock: ToolchainLock | None = None) -> None:
        self.tools = sandbox_dir / "tools"
        self._lock = lock

    @property
    def lock(self) -> ToolchainLock:
        self._lock = self._lock or load_lock()
        return self._lock

    def expected(self, tool: str) -> tuple[str, str]:
        """(version, digest) that the installed files must have."""
        entry = self.lock.tools.get(tool)
        if entry is None:
            raise SentinelError(ErrorClass.TOOL_UNAVAILABLE, f"{tool}: not a pinned tool")
        return entry.version, entry.digest

    def verify(self, tool: str) -> str:
        """Hash the installed files again; returns their digest."""
        _, digest = self.expected(tool)
        folder = self.tools / tool
        if not folder.is_dir():
            raise SentinelError(ErrorClass.TOOL_UNAVAILABLE, f"{tool}: not installed for the sandbox")
        if folder_digest(folder) != digest:
            raise SentinelError(ErrorClass.TOOL_UNAVAILABLE, f"{tool}: the installed files differ from the pinned ones")
        return digest

    def command(self, name: str) -> Command:
        command = COMMANDS.get(name)
        if command is None:
            raise SentinelError(ErrorClass.TOOL_UNAVAILABLE, f"{name}: this program is not allowed in the sandbox")
        return command

    def digest(self, name: str) -> str:
        """``sha256:…`` over all tools that a command uses. It names exactly what ran, like the digest of an image."""
        parts = [f"{tool}\0{self.expected(tool)[1]}\n" for tool in sorted(self.command(name).needs)]
        return "sha256:" + hashlib.sha256("".join(parts).encode()).hexdigest()
