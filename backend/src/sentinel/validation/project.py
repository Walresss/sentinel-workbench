"""Test projects: the exact files one validation run sees, as one hashed document.

A project holds the code under test, one test file and a configuration that Sentinel writes itself. Build scripts,
settings files and dependencies of the code under test are never used. All of it is untrusted code: it is kept as data
here and only ever leaves this process as files for the isolated runner.

Every test file follows one contract, so the command never depends on user input: ``test/Claim.t.sol`` declares
``ClaimTest`` with ``test_preconditions()`` and ``test_claim()``, and the claim fails with ``CLAIM_MARKER`` when the
weakness was not shown. Any other failure says nothing about the claim.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinel.contracts.sources import normalize_path, string_imports, strip_comments, write_files
from sentinel.core.errors import ErrorClass, SentinelError

SCHEMA = "sentinel.validation-project/1"
MEDIA_TYPE = "application/json"
TEST_PATH, CONFIG_PATH, TARGET_DIR = "test/Claim.t.sol", "foundry.toml", "target"
TEST_CONTRACT = "ClaimTest"
TESTS = ("test_preconditions()", "test_claim()")
CLAIM_MARKER = "SENTINEL_CLAIM_NOT_SHOWN"
MAX_TEST_BYTES = 64 * 1024
MAX_PROJECT_BYTES = 12 * 1024 * 1024

# Ways a test could ask for the host, the network or real keys. This is a filter with a clear message, not the
# protection: a cheatcode can be reached without naming it. The protection is the isolated runner.
TEST_FORBIDDEN = re.compile(
    r"\bffi\b|createFork|createSelectFork|selectFork|rollFork|\brpc\b|rpcUrl|https?://|broadcast|\benv[A-Z]\w*\s*\("
    r"|\benvOr\b|readFile|writeFile|removeFile|writeLine|readLine|readDir|privateKey|deriveKey|\bprompt\w*\s*\("
    r"|forge-config",
    re.IGNORECASE,
)
_COMPILER = re.compile(r"v?(\d{1,2}\.\d{1,2}\.\d{1,3})(?:\+commit\.[0-9a-f]{8})?")
_EVM = re.compile(r"[a-zA-Z]{3,20}")


def _invalid(message: str) -> SentinelError:
    return SentinelError(ErrorClass.INVALID_INPUT, message)


@dataclass(frozen=True)
class Project:
    files: dict[str, str]
    compiler_version: str

    def document(self) -> bytes:
        return json.dumps(
            {"schema": SCHEMA, "compiler_version": self.compiler_version, "files": self.files},
            sort_keys=True, ensure_ascii=False, separators=(",", ":"),
        ).encode()  # fmt: skip

    @property
    def test_sha256(self) -> bytes:
        return hashlib.sha256(self.files[TEST_PATH].encode()).digest()

    def file_hashes(self) -> list[dict[str, str]]:
        return [{"path": p, "sha256": hashlib.sha256(c.encode()).hexdigest()} for p, c in sorted(self.files.items())]


def load_project(document: bytes) -> Project:
    data = json.loads(document)
    if data.get("schema") != SCHEMA:
        raise SentinelError(ErrorClass.INVALID_RESPONSE, "the stored test project has an unknown format")
    return Project(files=dict(data["files"]), compiler_version=data["compiler_version"])


def check_test(source: str) -> None:
    """Refuse a test that does not follow the test contract or asks for the host, the network or keys."""
    if len(source.encode("utf-8", "replace")) > MAX_TEST_BYTES:
        raise _invalid(f"the test is larger than {MAX_TEST_BYTES} bytes")
    if "\x00" in source or any(0xD800 <= ord(c) <= 0xDFFF for c in source):
        raise _invalid("the test is not plain text")
    if found := TEST_FORBIDDEN.search(source):
        raise _invalid(f"the test uses {found.group()[:40]!r}, which a validation test may not do")
    code = strip_comments(source)
    missing = [
        what
        for what, pattern in (
            (f"contract {TEST_CONTRACT}", rf"\bcontract\s+{TEST_CONTRACT}\b"),
            (TESTS[0], r"\bfunction\s+test_preconditions\s*\(\s*\)"),
            (TESTS[1], r"\bfunction\s+test_claim\s*\(\s*\)"),
            (f"the failure reason {CLAIM_MARKER}", rf"[\"']{CLAIM_MARKER}[\"']"),
        )
        if not re.search(pattern, code)
    ]
    if missing:
        raise _invalid(f"the test must contain {', '.join(missing)}")


def _check_imports(files: dict[str, str], remappings: list[str]) -> None:
    pairs = sorted((r.split("=", 1) for r in remappings), key=lambda p: -len(p[0]))
    for wanted in string_imports(files[TEST_PATH]):
        path = wanted
        if path.startswith(("./", "../")):
            path = posixpath.join(posixpath.dirname(TEST_PATH), path)
        else:
            path = next((new + path[len(old) :] for old, new in pairs if path.startswith(old)), path)
        if posixpath.normpath(path) not in files:
            raise _invalid(f"the test imports {wanted[:120]!r}, which is not part of the project")


def _config(source_dir: str, compiler: str, remappings: list[str], settings: dict[str, Any]) -> str:
    """The whole configuration. ``out`` and ``cache_path`` lie in the runner's scratch space; the input is read-only."""
    values: dict[str, Any] = {
        "src": source_dir,
        "test": "test",
        "out": "/work/out",
        "cache_path": "/work/cache",
        "libs": [],
        "solc": compiler,
        "auto_detect_solc": False,
        "offline": True,
        "auto_detect_remappings": False,
        "remappings": remappings,
        "ffi": False,
        "fs_permissions": [],
        **settings,
    }
    lines = [f"{key} = {json.dumps(value)}" for key, value in values.items()]
    return "# Written by Sentinel. Settings of the code under test are not used.\n[profile.default]\n" + "\n".join(
        [*lines, ""]
    )


def _finished(files: dict[str, str], compiler: str, remappings: list[str]) -> Project:
    _check_imports(files, remappings)
    project = Project(files, compiler)
    if len(project.document()) > MAX_PROJECT_BYTES:
        raise _invalid(f"the test project is larger than {MAX_PROJECT_BYTES} bytes")
    return project


def fixture_project(files: dict[str, str], compiler: str, evm_version: str) -> Project:
    check_test(files[TEST_PATH])
    config = _config("src", compiler, [], {"evm_version": evm_version})
    return _finished({**files, CONFIG_PATH: config}, compiler, [])


def target_project(
    sources: dict[str, str], test: str, *, compiler_version: str | None, settings: dict[str, Any]
) -> Project:
    """Stored source of one snapshot under ``target/`` plus one test. Nothing from outside the snapshot is added."""
    match = _COMPILER.fullmatch(compiler_version or "")
    if match is None:
        raise _invalid("the source version has no exact compiler release, so a test result could not be repeated")
    check_test(test)
    remappings = []
    for item in settings.get("remappings") or []:
        prefix, _, target = str(item).partition("=")
        if not prefix or not target or ":" in prefix:
            raise _invalid(f"import remapping {str(item)[:120]!r} is not supported in a test project")
        remappings.append(f"{prefix}={_below(target)}")
    known = {r.partition("=")[0] for r in remappings}
    for top in sorted({p.split("/", 1)[0] + "/" for p in sources if "/" in p} - known):
        remappings.append(f"{top}={TARGET_DIR}/{top}")
    files = {_below(path): text for path, text in sources.items()}
    files[TEST_PATH] = test
    files[CONFIG_PATH] = _config(TARGET_DIR, match[1], remappings, _compiler_settings(settings))
    return _finished(files, match[1], remappings)


def _below(path: str) -> str:
    return f"{TARGET_DIR}/{normalize_path(path)}" + ("/" if path.endswith("/") else "")


def _compiler_settings(settings: dict[str, Any]) -> dict[str, Any]:
    """The few settings that change the compiled code, each checked; everything else is dropped."""
    out: dict[str, Any] = {}
    optimizer = settings.get("optimizer")
    if isinstance(optimizer, dict) and isinstance(optimizer.get("enabled"), bool):
        out["optimizer"] = optimizer["enabled"]
        runs = optimizer.get("runs")
        if isinstance(runs, int) and not isinstance(runs, bool) and 0 <= runs <= 2**32 - 1:
            out["optimizer_runs"] = runs
    if isinstance(settings.get("viaIR"), bool):
        out["via_ir"] = settings["viaIR"]
    evm = settings.get("evmVersion")
    if isinstance(evm, str) and _EVM.fullmatch(evm):
        out["evm_version"] = evm
    return out


def write_project(project: Project, directory: Path) -> None:
    """Write the project as plain files for the runner's read-only input. Nothing is executed, linked or overwritten."""
    write_files(project.files, directory)
