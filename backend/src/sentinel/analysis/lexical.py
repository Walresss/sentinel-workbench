"""Lexical Solidity scanner: Windows-safe, in-process static checks on source *text*.

Safety: the source is treated purely as data. Nothing is compiled, imported, resolved or executed; imports are
reported, not fetched. The scanner is a single linear pass plus simple regexes on the comment/string-stripped
text (no nested quantifiers), and input size is capped.

Scope: this produces *lexical observations* (constructs worth a reviewer's attention), not verified findings.
It does not parse Solidity, does not understand control or data flow, and cannot replace Slither or other
analyzers, which need the isolated execution tier.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass, field

from sentinel.core.errors import ErrorClass, SentinelError

MAX_SOURCE_BYTES = 2 * 1024 * 1024  # single source file limit

_PRAGMA = re.compile(r"\bpragma\s+solidity\s+([^;]{1,120});")
_DECL = re.compile(r"\b(abstract\s+contract|contract|interface|library)\s+([A-Za-z_$][A-Za-z0-9_$]{0,100})")
_IMPORT = re.compile(r"\bimport\b")
_SPDX = re.compile(r"SPDX-License-Identifier:\s*([A-Za-z0-9.+()\- ]{1,100})")

ENGINE_ID = "sentinel-lexical"
ENGINE_VERSION = "2"  # bump whenever rules or output change: results are cached per version

# (rule id, category, regex on stripped code, description)
_RULES: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    ("tx-origin", "authorization", re.compile(r"\btx\s*\.\s*origin\b"),
     "tx.origin used (authorization via tx.origin is unsafe)"),
    ("delegatecall", "external-call", re.compile(r"\.\s*delegatecall\b"),
     "delegatecall: callee code runs in this contract's storage"),
    ("selfdestruct", "lifecycle", re.compile(r"\b(selfdestruct|suicide)\s*\("), "selfdestruct call"),
    ("inline-assembly", "low-level", re.compile(r"\bassembly\b"),
     "inline assembly block (bypasses compiler safety checks)"),
    ("low-level-call", "external-call", re.compile(r"\.\s*call\s*[{(]"),
     "low-level call: return value and reentrancy need review"),
    ("block-timestamp", "time-dependence", re.compile(r"\bblock\s*\.\s*timestamp\b"),
     "block.timestamp used (miner/validator influence)"),
    ("ecrecover", "cryptography", re.compile(r"\becrecover\s*\("),
     "ecrecover: check malleability and zero-address result"),
    ("unchecked-block", "arithmetic", re.compile(r"\bunchecked\s*\{"), "unchecked arithmetic block"),
)  # fmt: skip
FLOATING_PRAGMA = ("floating-pragma", "compiler", "floating pragma: the compiler version is not fixed")
RULE_CATEGORIES = {rule: category for rule, category, _, _ in _RULES} | {FLOATING_PRAGMA[0]: FLOATING_PRAGMA[1]}


@dataclass(frozen=True)
class Observation:
    rule: str
    line: int
    description: str


@dataclass
class LexicalReport:
    engine: str = ENGINE_ID
    engine_version: str = ENGINE_VERSION
    kind: str = "lexical_observations_not_findings"
    spdx_identifiers: list[str] = field(default_factory=list)
    pragmas: list[str] = field(default_factory=list)
    floating_pragma: bool = False
    declarations: list[dict[str, str | int]] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    lines: int = 0


def strip_code(source: str) -> tuple[str, list[tuple[int, str]], list[tuple[int, str]]]:
    """Replace comments and string literals by spaces (newlines kept). Returns code, strings, comments."""
    out: list[str] = []
    strings: list[tuple[int, str]] = []
    comments: list[tuple[int, str]] = []
    i, n = 0, len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            end = source.find("\n", i)
            end = n if end == -1 else end
            comments.append((i, source[i:end]))
            out.append(" " * (end - i))
            i = end
        elif ch == "/" and nxt == "*":
            end = source.find("*/", i + 2)
            end = n if end == -1 else end + 2
            chunk = source[i:end]
            comments.append((i, chunk))
            out.append("".join("\n" if c == "\n" else " " for c in chunk))
            i = end
        elif ch in ('"', "'"):
            j = i + 1
            while j < n and source[j] != ch and source[j] != "\n":
                j += 2 if source[j] == "\\" else 1
            end = min(j + 1, n)
            strings.append((i, source[i + 1 : min(j, n)]))
            out.append(" " * (end - i))
            i = end
        else:
            out.append(ch)
            i += 1
    return "".join(out), strings, comments


def _line_index(code: str) -> list[int]:
    return [m.start() for m in re.finditer("\n", code)]


def scan(source: str) -> LexicalReport:
    if len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise SentinelError(ErrorClass.INVALID_INPUT, "source exceeds the 2 MiB single-file limit")
    code, strings, comments = strip_code(source)
    newlines = _line_index(code)
    report = LexicalReport(lines=len(newlines) + 1)

    def line_of(offset: int) -> int:
        return bisect_left(newlines, offset) + 1

    for _, text in comments:
        report.spdx_identifiers.extend(m.group(1).strip() for m in _SPDX.finditer(text))
    for m in _PRAGMA.finditer(code):
        version = " ".join(m.group(1).split())
        report.pragmas.append(version)
        if not re.fullmatch(r"=?\s*\d+\.\d+\.\d+", version):
            report.floating_pragma = True
            report.observations.append(Observation(FLOATING_PRAGMA[0], line_of(m.start()), FLOATING_PRAGMA[2]))
    for m in _DECL.finditer(code):
        report.declarations.append(
            {"kind": " ".join(m.group(1).split()), "name": m.group(2), "line": line_of(m.start())}
        )
    string_offsets = [pos for pos, _ in strings]  # already in source order
    for m in _IMPORT.finditer(code):
        stop = code.find(";", m.end())
        stop = len(code) if stop == -1 else stop
        first = bisect_left(string_offsets, m.end())
        if first < len(strings) and string_offsets[first] < stop:
            report.imports.append(strings[first][1][:300])
    for rule, _, pattern, description in _RULES:
        for m in pattern.finditer(code):
            report.observations.append(Observation(rule, line_of(m.start()), description))
    report.observations.sort(key=lambda o: (o.line, o.rule))
    return report
