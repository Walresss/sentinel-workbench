"""Fetch the pinned tools and put them into the sandbox folder (ADR-045). Nothing is executed here.

Only the addresses in ``config/toolchain.lock.yaml`` are fetched. A download counts only with the checksum that its
publisher states; wheels and archives are unpacked as plain files, so no installer or build script ever runs.
"""

from __future__ import annotations

import hashlib
import shutil
import urllib.request
import uuid
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import IO
from urllib.parse import urlsplit

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.sandbox import win32
from sentinel.sandbox.appcontainer import TOOLS_CAPABILITY
from sentinel.sandbox.toolchain import Download, LockedTool, Toolchain, folder_digest

MAX_DOWNLOAD_BYTES = 300 * 1024 * 1024
MAX_UNPACKED_BYTES = 1024 * 1024 * 1024
ASSETS = Path(__file__).with_name("assets")  # our own files that belong to a tool, by tool name


Opener = Callable[[str], IO[bytes]]


def open_https(url: str) -> IO[bytes]:
    """Public files over HTTPS without any credential. GitHub answers with a redirect; the checksum decides anyway."""
    request = urllib.request.Request(url, headers={"User-Agent": "sentinel-toolchain/1"})  # noqa: S310 - see below
    response: IO[bytes] = urllib.request.urlopen(request, timeout=60)  # noqa: S310 - the lock file allows https only
    return response


def fetch(download: Download, cache: Path, opener: Opener = open_https) -> Path:
    """The download from the cache or the network, with a correct checksum in either case."""
    cache.mkdir(parents=True, exist_ok=True)
    target = cache / f"{download.sha256[:16]}-{PurePosixPath(urlsplit(download.url).path).name}"
    if not target.is_file():
        partial, size = target.with_name(f"{target.name}.{uuid.uuid4().hex}.part"), 0
        try:
            with opener(download.url) as response, partial.open("wb") as handle:
                while chunk := response.read(1024 * 1024):
                    size += len(chunk)
                    if size > MAX_DOWNLOAD_BYTES:
                        raise SentinelError(ErrorClass.INVALID_RESPONSE, f"{target.name}: larger than allowed")
                    handle.write(chunk)
            _check(partial, download)
            partial.replace(target)
        except OSError as exc:  # includes every error of urllib
            raise SentinelError(ErrorClass.TRANSIENT, f"{target.name}: {type(exc).__name__}") from None
        finally:
            partial.unlink(missing_ok=True)
    _check(target, download)
    return target


def _check(path: Path, download: Download) -> None:
    with path.open("rb") as handle:
        if hashlib.file_digest(handle, "sha256").hexdigest() != download.sha256:
            raise SentinelError(
                ErrorClass.INVALID_RESPONSE, f"{path.name}: the checksum is not the one of the publisher"
            )


def unpack(archive: Path, download: Download, folder: Path) -> None:
    target = folder / download.into
    target.mkdir(parents=True, exist_ok=True)
    if isinstance(download.unpack, str) and download.unpack != "all":
        shutil.copyfile(archive, _inside(target, download.unpack))
        return
    with zipfile.ZipFile(archive) as bundle:
        members = [entry for entry in bundle.infolist() if not entry.is_dir()]
        if download.unpack != "all":
            members = [entry for entry in members if entry.filename in download.unpack]
            if len(members) != len(download.unpack):
                raise SentinelError(ErrorClass.INVALID_RESPONSE, f"{archive.name}: a pinned file is not in the archive")
        if sum(entry.file_size for entry in members) > MAX_UNPACKED_BYTES:
            raise SentinelError(ErrorClass.INVALID_RESPONSE, f"{archive.name}: unpacks to more than allowed")
        for entry in members:
            path = _inside(target, entry.filename)
            path.parent.mkdir(parents=True, exist_ok=True)
            with bundle.open(entry) as source, path.open("xb") as handle:
                shutil.copyfileobj(source, handle)


def _inside(folder: Path, name: str) -> Path:
    path = folder / name
    if "\\" in name or ":" in name or not path.resolve().is_relative_to(folder.resolve()):
        raise SentinelError(ErrorClass.INVALID_RESPONSE, "an archive names a file outside of its folder")
    return path


def tool_folder(sandbox_dir: Path, name: str) -> Path:
    """A new, empty ``tools/<name>`` that our containers may read and only this account may change."""
    if not sandbox_dir.is_dir():
        win32.create_private_directory(sandbox_dir, {})
    tools = sandbox_dir / "tools"
    grants = {win32.capability_sid(TOOLS_CAPABILITY): win32.READ_EXECUTE}
    if not tools.is_dir():
        win32.create_private_directory(tools, grants, lasting=True)
    win32.create_private_directory(tools / name, grants, lasting=True)
    return tools / name


def install(
    toolchain: Toolchain, name: str, tool: LockedTool, cache: Path, opener: Opener = open_https, *, keep: bool = True
) -> str:
    """Install one tool under a temporary name and rename it only if all of its files are the pinned ones."""
    archives = [(fetch(download, cache, opener), download) for download in tool.downloads]
    new = tool_folder(toolchain.tools.parent, f"{name}.{uuid.uuid4().hex}")
    try:
        for archive, download in archives:
            unpack(archive, download, new)
        if (ASSETS / name).is_dir():
            for asset in (p for p in (ASSETS / name).iterdir() if p.is_file()):
                (new / asset.name).write_bytes(asset.read_bytes().replace(b"\r\n", b"\n"))
        digest = folder_digest(new)
        if digest != tool.digest:
            raise SentinelError(
                ErrorClass.INVALID_RESPONSE, f"{name}: the installed files are not the pinned ones ({digest})"
            )
        target = toolchain.tools / name
        if target.exists():
            shutil.rmtree(target)
        new.rename(target)
        for archive, _ in archives if not keep else ():
            archive.unlink()
        return digest
    finally:
        shutil.rmtree(new, ignore_errors=True)
