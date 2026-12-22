"""Analyzer adapters: one common warning schema, the built-in lexical engine and Slither (ADR-001, ADR-039).

A warning is what a tool printed. It is never a validated vulnerability: triage comes later. Severity and
confidence are stored exactly as the tool reports them.

Slither runs only in the isolated runner (ADR-045). Its command line and its ``--json`` output were checked with
Slither 0.11.6 and solc 0.8.30 on the demonstration contracts of this repository; a recorded output is a test file.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

from sentinel.analysis.lexical import ENGINE_ID, ENGINE_VERSION, RULE_CATEGORIES
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.sandbox.argv import ArgvProfile
from sentinel.sandbox.runner import SandboxRunner, SandboxSpec
from sentinel.sandbox.toolchain import solc_tool

ASSESSMENT = "unvalidated_tool_warning"
MAX_WARNINGS = 5000
_EXCERPT_LINES, _EXCERPT_CHARS = 5, 600
_RAW_LIMIT = 16 * 1024


@dataclass(frozen=True)
class ToolWarning:
    detector_id: str
    category: str
    title: str
    description: str
    tool_severity: str
    tool_confidence: str
    locations: list[dict[str, Any]] = field(default_factory=list)  # [{path, line_start, line_end}]
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ParsedOutput:
    warnings: list[ToolWarning]
    problems: list[str]  # partial results: file errors, truncation, ignored entries


def _invalid(tool: str, what: str) -> SentinelError:
    return SentinelError(ErrorClass.INVALID_RESPONSE, f"{tool} output is not usable: {what}")


def _load(tool: str, data: bytes) -> dict[str, Any]:
    try:
        parsed = json.loads(data)
    except (ValueError, RecursionError):
        raise _invalid(tool, "not JSON") from None
    if not isinstance(parsed, dict):
        raise _invalid(tool, "not a JSON object")
    return parsed


def clean(value: Any, limit: int) -> str:
    """Printable, bounded text from untrusted tool output."""
    return "".join(c if c.isprintable() or c == "\n" else " " for c in str(value or ""))[:limit]


def excerpt(files: dict[str, str], locations: list[dict[str, Any]]) -> str:
    """The cited source lines, taken from the stored snapshot and never from the tool's own text."""
    if not locations or locations[0]["path"] not in files:
        return ""
    lines = files[locations[0]["path"]].split("\n")  # as tools count; splitlines() also breaks on \f or U+2028
    start = max(int(locations[0]["line_start"]), 1)
    stop = min(int(locations[0]["line_end"]), start + _EXCERPT_LINES - 1, len(lines))
    return clean("\n".join(lines[start - 1 : stop]), _EXCERPT_CHARS)


def fingerprint(tool: str, warning: ToolWarning, text: str, occurrence: int) -> bytes:
    """Stable across line shifts: tool, detector, file, normalized excerpt and occurrence number."""
    path = warning.locations[0]["path"] if warning.locations else ""
    parts = [tool, warning.detector_id, path, " ".join(text.split()), str(occurrence)]
    return hashlib.sha256("\x1f".join(parts).encode()).digest()


# --- built-in lexical engine ----------------------------------------


def parse_lexical(data: bytes, known_paths: set[str]) -> ParsedOutput:
    parsed = _load(ENGINE_ID, data)
    if parsed.get("engine") != ENGINE_ID or parsed.get("engine_version") != ENGINE_VERSION:
        raise _invalid(ENGINE_ID, "unexpected engine or version")
    if not isinstance(parsed.get("files"), list):
        raise _invalid(ENGINE_ID, "no file reports")
    warnings: list[ToolWarning] = []
    for report in parsed["files"]:
        if report["path"] not in known_paths:
            raise _invalid(ENGINE_ID, "a report names a file that is not in the snapshot")
        for item in report["observations"]:
            rule, line = str(item["rule"]), int(item["line"])
            warnings.append(
                ToolWarning(
                    detector_id=rule,
                    category=RULE_CATEGORIES.get(rule, "other"),
                    title=rule.replace("-", " "),
                    description=clean(item["description"], 2000),
                    tool_severity="informational",  # a lexical match says nothing about impact
                    tool_confidence="low",
                    locations=[{"path": report["path"], "line_start": line, "line_end": line}],
                    raw=item,
                )
            )
    problems = [f"{e['path']}: {e['error']}" for e in parsed.get("file_errors") or []]
    if parsed.get("truncated"):
        problems.append("observation limit reached; later observations were dropped")
    return ParsedOutput(warnings, problems)


# --- Slither (isolated tier only) ----------------------------------------

SLITHER = "slither"
SLITHER_SOURCES = "/input/src/"
SLITHER_COMMAND = (
    "slither", "/input/standard-input.json", "--compile-force-framework", "solc-json",
    "--solc", "/tools/solc/solc.exe", "--solc-working-dir", "/input/src",
    "--fail-none",  # otherwise the exit code says only that something was found
    "--json", "-",
)  # fmt: skip
SLITHER_VERSION = ("slither", "--version")


def slither_command(release: str | None = None) -> tuple[str, ...]:
    """The same command with another pinned release of the compiler."""
    if release is None:
        return SLITHER_COMMAND
    program = f"/tools/{solc_tool(release)}/solc.exe"
    return (f"slither-{release}", *(program if a == "/tools/solc/solc.exe" else a for a in SLITHER_COMMAND[1:]))


_SLITHER_LEVELS = {"High", "Medium", "Low", "Informational", "Optimization"}


def detect_slither(sandbox: SandboxRunner) -> str:
    """The version that Slither itself reports in the isolated runner. It must be the pinned one."""
    status = sandbox.runtime_status()
    if not status.available:
        raise SentinelError(ErrorClass.SANDBOX_UNAVAILABLE, f"Slither needs isolated execution: {status.reason}")
    pinned = sandbox.installed(SLITHER)
    spec = SandboxSpec(
        profile_id="analyze", image_digest=str(sandbox.image_digest(SLITHER)), argv=SLITHER_VERSION, timeout_s=60,
        cpus=2, memory_mb=1024, pids=8, work_tmpfs_mb=16,
    )  # fmt: skip
    result = sandbox.run(spec, ArgvProfile.exact("analyze", SLITHER_VERSION))
    reported = result.stdout.decode("utf-8", "replace").strip()
    if result.exit_code != 0 or reported != pinned:
        raise SentinelError(ErrorClass.TOOL_UNAVAILABLE, f"Slither did not report the pinned version {pinned}")
    return reported


def slither_error(data: bytes) -> str | None:
    """What Slither says about its own failure, e.g. an error of the compiler."""
    try:
        document = _load(SLITHER, data)
    except SentinelError:
        return None
    text = " ".join(clean(document.get("error"), 400).split())
    return f"Slither: {text}" if text else None


def parse_slither(data: bytes, known_paths: set[str]) -> ParsedOutput:
    parsed = _load(SLITHER, data)
    if parsed.get("success") is not True:
        raise _invalid(SLITHER, f"the tool reported failure: {clean(parsed.get('error'), 300)}")
    results = parsed.get("results")
    detectors = results.get("detectors", []) if isinstance(results, dict) else None
    if not isinstance(detectors, list):
        raise _invalid(SLITHER, "no detector results")
    warnings: list[ToolWarning] = []
    problems: list[str] = []
    for item in detectors[:MAX_WARNINGS]:
        if not isinstance(item, dict) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,80}", str(item.get("check"))):
            problems.append("ignored an entry without a valid detector id")
            continue
        impact, confidence = item.get("impact"), item.get("confidence")
        if impact not in _SLITHER_LEVELS or confidence not in _SLITHER_LEVELS:
            problems.append(f"ignored {item['check']}: unknown impact or confidence")
            continue
        warnings.append(
            ToolWarning(
                detector_id=item["check"],
                category="slither",
                title=item["check"].replace("-", " "),
                description=clean(item.get("description"), 4000),
                tool_severity=impact,
                tool_confidence=confidence,
                locations=_slither_locations(item.get("elements"), known_paths),
                raw=item if len(json.dumps(item)) <= _RAW_LIMIT else {"omitted": "entry larger than 16 KiB"},
            )
        )
    if len(detectors) > MAX_WARNINGS:
        problems.append(f"only the first {MAX_WARNINGS} warnings were kept")
    return ParsedOutput(warnings, problems)


def _slither_locations(elements: Any, known_paths: set[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for element in elements[:50] if isinstance(elements, list) else []:
        mapping = element.get("source_mapping") if isinstance(element, dict) else None
        if not isinstance(mapping, dict):
            continue
        lines = [n for n in mapping.get("lines") or [] if isinstance(n, int) and n > 0]
        path = str(mapping.get("filename_absolute")).removeprefix(SLITHER_SOURCES)
        if lines and path in known_paths:  # paths outside the snapshot are never recorded
            out.append({"path": path, "line_start": min(lines), "line_end": max(lines)})
    return out
