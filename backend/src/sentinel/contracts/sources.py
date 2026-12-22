"""Source bundles as untrusted *data*.

- Nothing here compiles, executes or follows anything in the source; comments and metadata are untrusted text.
- Paths are normalized relative POSIX paths: no absolute paths, drive letters, ``..``, NUL or control characters.
- Limits: file count, per-file and total size; files must be UTF-8 text without NUL bytes.
- Hashes: per-file SHA-256 and a bundle SHA-256 over (paths, file hashes, language, compiler version, settings),
  so the same sources compiled differently form a different snapshot.
- Dependency mapping is static text analysis of ``import`` directives (after stripping comments), resolved inside
  the bundle with the bundle's remappings; external packages and unresolved imports are reported, never fetched.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sentinel.core.errors import ErrorClass, SentinelError

MAX_FILES = 1000
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 16 * 1024 * 1024
MAX_PATH_LENGTH = 300
_PATH_RE = re.compile(r"^[A-Za-z0-9_@+.\-][A-Za-z0-9_@+.\-/ ]*$")
_TOKEN_RE = re.compile(r"""//|/\*|["']""")
_STRING_IMPORT_RE = re.compile(
    r"""\bimport\s+(?:(?:\{[^{};"']{0,5000}\}|\*\s+as\s+\w{1,128}|\w{1,128})\s+from\s+)?["']([^"'\n]{1,300})["']"""
)
_PRAGMA_RE = re.compile(r"\bpragma\s+solidity\s+([^;]{1,80});")
_SPDX_RE = re.compile(r"SPDX-License-Identifier:\s*([A-Za-z0-9.\-+ ()]{1,80})")
_DECL_RE = re.compile(r"\b(?:abstract\s+contract|contract|interface|library)\s+([A-Za-z_]\w{0,127})")
_VERSION_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.\-+]{1,80})?$")


@dataclass(frozen=True)
class SourceInput:
    path: str
    content: bytes


@dataclass
class SourceBundle:
    language: str
    compiler_version: str | None
    settings: dict[str, Any]
    files: list[SourceInput]
    contract_name: str | None = None
    fully_qualified_name: str | None = None
    file_sha256: dict[str, bytes] = field(default_factory=dict)

    @property
    def total_bytes(self) -> int:
        return sum(len(f.content) for f in self.files)

    def bundle_sha256(self) -> bytes:
        canonical = json.dumps(
            {
                "files": sorted([f.path, self.file_sha256[f.path].hex()] for f in self.files),
                "language": self.language,
                "compiler_version": self.compiler_version,
                "settings": self.settings,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode()).digest()


def strip_comments(text: str) -> str:
    """Remove Solidity comments but keep string literals (``import "https://..."`` contains ``//``).

    Linear in the input: every token is found with one forward search, so unterminated comments cannot cause
    quadratic backtracking on hostile files."""
    out: list[str] = []
    pos = 0
    while (token := _TOKEN_RE.search(text, pos)) is not None:
        start, kind = token.start(), token.group()
        out.append(text[pos:start])
        if kind == "//":
            end = text.find("\n", start)
            pos = len(text) if end < 0 else end
        elif kind == "/*":
            end = text.find("*/", start + 2)
            out.append(" ")
            pos = len(text) if end < 0 else end + 2
        else:
            end = start + 1
            while end < len(text) and text[end] not in (kind, "\n"):
                end += 2 if text[end] == "\\" else 1
            pos = min(end + 1, len(text))
            out.append(text[start:pos])
    out.append(text[pos:])
    return "".join(out)


def _bad(message: str) -> SentinelError:
    return SentinelError(ErrorClass.INVALID_INPUT, message)


def normalize_path(raw: str) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > MAX_PATH_LENGTH:
        raise _bad("source path must be 1-300 characters")
    path = raw.replace("\\", "/")
    if path.startswith("/") or re.match(r"^[A-Za-z]:", path) or any(ord(c) < 32 for c in path):
        raise _bad(f"source path must be relative and printable: {raw[:80]!r}")
    normalized = posixpath.normpath(path)
    if normalized in (".", "") or normalized.startswith("../") or normalized == ".." or "/../" in f"/{normalized}/":
        raise _bad(f"source path escapes the bundle: {raw[:80]!r}")
    if not _PATH_RE.fullmatch(normalized):
        raise _bad(f"source path has unsupported characters: {raw[:80]!r}")
    return normalized


def write_files(files: dict[str, str], directory: Path) -> None:
    """Write source text as plain files for an isolated tool. Nothing is executed, linked or overwritten."""
    root = directory.resolve()
    for name, text in files.items():
        path = (root / normalize_path(name)).resolve()
        if not path.is_relative_to(root):  # e.g. a reserved device name on Windows
            raise _bad(f"path {name[:120]!r} leaves the input directory")
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with path.open("xb") as handle:
                handle.write(text.encode())
        except FileExistsError:
            raise _bad(f"two files differ only in case: {name[:120]!r}") from None


def _check_settings(settings: Any) -> None:
    """Settings are stored as JSONB: bounded, finite numbers, no NUL or lone surrogates."""
    if settings is None:
        return
    try:
        encoded = json.dumps(settings, allow_nan=False, ensure_ascii=False).encode("utf-8")
    except (ValueError, TypeError, RecursionError):  # UnicodeEncodeError is a ValueError
        raise _bad("compiler settings must be plain JSON") from None
    if not isinstance(settings, dict) or len(encoded) > 256 * 1024 or b"\\u0000" in encoded:
        raise _bad("compiler settings must be a JSON object of at most 256 KiB without NUL characters")


def _language(raw: Any) -> str:
    value = str(raw or "Solidity").strip().lower()
    return value if value in ("solidity", "vyper") else "other"


def build_bundle(
    files: list[tuple[str, str | bytes]],
    *,
    language: str | None,
    compiler_version: str | None,
    settings: dict[str, Any] | None,
    contract_name: str | None = None,
) -> SourceBundle:
    if not files:
        raise _bad("a source bundle needs at least one file")
    if len(files) > MAX_FILES:
        raise _bad(f"a source bundle may contain at most {MAX_FILES} files")
    if compiler_version is not None and not _VERSION_RE.fullmatch(compiler_version.strip()):
        raise _bad("compiler_version must look like 0.8.20 or 0.8.20+commit.a1b79de6")
    _check_settings(settings)
    seen: set[str] = set()
    inputs: list[SourceInput] = []
    hashes: dict[str, bytes] = {}
    total = 0
    for raw_path, raw_content in files:
        path = normalize_path(raw_path)
        if path in seen:
            raise _bad(f"duplicate source path {path!r}")
        seen.add(path)
        try:
            content = raw_content.encode("utf-8") if isinstance(raw_content, str) else raw_content
        except UnicodeEncodeError:
            raise _bad(f"{path}: not valid Unicode text") from None
        if len(content) > MAX_FILE_BYTES:
            raise _bad(f"{path}: larger than {MAX_FILE_BYTES} bytes")
        total += len(content)
        if total > MAX_TOTAL_BYTES:
            raise _bad(f"source bundle larger than {MAX_TOTAL_BYTES} bytes")
        if b"\x00" in content:
            raise _bad(f"{path}: binary content is not accepted")
        try:
            content.decode("utf-8")
        except UnicodeDecodeError:
            raise _bad(f"{path}: not UTF-8 text") from None
        inputs.append(SourceInput(path, content))
        hashes[path] = hashlib.sha256(content).digest()
    name, fqn = _contract_name(contract_name, {f.path for f in inputs})
    return SourceBundle(
        language=_language(language),
        compiler_version=compiler_version.strip() if compiler_version else None,
        settings=settings or {},
        files=sorted(inputs, key=lambda f: f.path),
        contract_name=name,
        fully_qualified_name=fqn,
        file_sha256=hashes,
    )


def _contract_name(raw: str | None, paths: set[str]) -> tuple[str | None, str | None]:
    if not raw:
        return None, None
    path, sep, name = raw.rpartition(":")
    if not re.fullmatch(r"[A-Za-z_]\w{0,127}", name):
        raise _bad("contract_name must be Name or path/File.sol:Name")
    if not sep:
        return name, None
    normalized = normalize_path(path)
    if normalized not in paths:
        raise _bad(f"contract_name refers to {normalized!r}, which is not in the bundle")
    return name, f"{normalized}:{name}"


def from_standard_json(data: Any, *, compiler_version: str | None, contract_name: str | None) -> SourceBundle:
    """Accept a compiler standard-JSON input (``language``, ``sources{path:{content}}``, ``settings``)."""
    if not isinstance(data, dict) or not isinstance(data.get("sources"), dict):
        raise _bad("standard JSON input needs a 'sources' object")
    files: list[tuple[str, str | bytes]] = []
    for path, entry in data["sources"].items():
        if not isinstance(entry, dict) or not isinstance(entry.get("content"), str):
            raise _bad(f"source {str(path)[:80]!r} has no inline 'content' (URLs are never fetched)")
        files.append((str(path), entry["content"]))
    raw_settings = data.get("settings")
    settings = (
        {k: v for k, v in raw_settings.items() if k != "outputSelection"} if isinstance(raw_settings, dict) else {}
    )  # output wiring is not source identity
    return build_bundle(files, language=data.get("language"), compiler_version=compiler_version,
                        settings=settings, contract_name=contract_name)  # fmt: skip


def string_imports(text: str) -> list[str]:
    """Paths of every ``import`` directive in one file, as written."""
    return _STRING_IMPORT_RE.findall(strip_comments(text))


def _remappings(settings: dict[str, Any]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for item in settings.get("remappings") or []:
        if isinstance(item, str) and "=" in item:
            prefix, _, target = item.partition("=")
            prefix = prefix.rpartition(":")[2]  # drop an optional context
            out.append((prefix, target))
    return sorted(out, key=lambda r: -len(r[0]))


def _package_of(path: str) -> str | None:
    parts = path.split("/")
    if parts[0].startswith("@") and len(parts) > 2:
        return "/".join(parts[:2])
    for marker in ("node_modules", "lib", "dependencies"):
        if marker in parts[:-1]:
            index = parts.index(marker)
            if index + 1 < len(parts) - 1:
                nxt = parts[index + 1]
                return "/".join(parts[index + 1 : index + 3]) if nxt.startswith("@") else nxt
    return None


def dependency_graph(bundle: SourceBundle) -> dict[str, Any]:
    """Static import graph, declared contracts, pragmas, licences, external packages and linked libraries."""
    paths = {f.path for f in bundle.files}
    remaps = _remappings(bundle.settings)
    files: dict[str, Any] = {}
    packages: dict[str, int] = {}
    for f in bundle.files:
        text = f.content.decode("utf-8")
        code = strip_comments(text)
        resolved: list[str] = []
        unresolved: list[str] = []
        for target in _STRING_IMPORT_RE.findall(code)[:500]:
            candidate = target
            if candidate.startswith(("./", "../")):  # relative to the importing file, then remapped (as solc does)
                candidate = posixpath.normpath(posixpath.join(posixpath.dirname(f.path), candidate))
            for prefix, replacement in remaps:
                if candidate.startswith(prefix):
                    candidate = replacement + candidate[len(prefix) :]
                    break
            candidate = posixpath.normpath(candidate)
            (resolved if candidate in paths else unresolved).append(candidate if candidate in paths else target)
        pragma = _PRAGMA_RE.search(code)
        spdx = _SPDX_RE.search(text)
        files[f.path] = {
            "imports": sorted(set(resolved)),
            "unresolved_imports": sorted(set(unresolved)),
            "pragma": pragma.group(1).strip() if pragma else None,
            "spdx": spdx.group(1).strip() if spdx else None,
            "declares": sorted(set(_DECL_RE.findall(code)))[:200],
            "sha256": bundle.file_sha256[f.path].hex(),
        }
        package = _package_of(f.path)
        if package:
            packages[package] = packages.get(package, 0) + 1
    libraries = bundle.settings.get("libraries")
    linked = (
        {
            f"{file}:{name}": str(address)
            for file, entries in libraries.items()
            if isinstance(entries, dict)
            for name, address in entries.items()
        }
        if isinstance(libraries, dict)
        else {}
    )
    imported = {i for info in files.values() for i in info["imports"]}
    return {
        "files": files,
        "entry_points": sorted(p for p in paths if p not in imported),
        "external_packages": dict(sorted(packages.items())),
        "unresolved_imports": sorted({u for info in files.values() for u in info["unresolved_imports"]}),
        "linked_libraries": linked,
        "note": "static text analysis of import directives; nothing was compiled, fetched or executed",
    }


def declared_licenses(graph: dict[str, Any]) -> list[str]:
    return sorted({info["spdx"] for info in graph["files"].values() if info.get("spdx")})[:50]


def declares_contract(graph: dict[str, Any], name: str | None, fqn: str | None) -> bool:
    if not name:
        return False
    if fqn:
        path = fqn.rpartition(":")[0]
        return name in graph["files"].get(path, {}).get("declares", [])
    return any(name in info.get("declares", []) for info in graph["files"].values())


def file_diff(old: dict[str, bytes], new: dict[str, bytes]) -> dict[str, Any]:
    """File-level diff between two snapshots (paths -> sha256)."""
    return {
        "added": sorted(p for p in new if p not in old),
        "removed": sorted(p for p in old if p not in new),
        "modified": sorted(p for p in new if p in old and old[p] != new[p]),
        "unchanged": sum(1 for p in new if p in old and old[p] == new[p]),
    }
