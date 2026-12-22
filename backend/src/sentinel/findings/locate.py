"""Stable identity of a code location: enclosing contract and function, code text and occurrence (ADR-040).

This reads source *text* only. It matches braces after comments and strings are blanked out; it is not a Solidity
parser. A place it cannot name gets ``None``, which is shown as an evidence gap and never guessed.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from dataclasses import dataclass
from functools import cached_property
from typing import Any

from sentinel.analysis.lexical import strip_code

_TOKEN = re.compile(
    r"\b(?P<kind>contract|interface|library)\s+(?P<name>[A-Za-z_$][\w$]{0,200})"
    r"|\b(?P<fkind>function|modifier)\s+(?P<fname>[A-Za-z_$][\w$]{0,200})"
    r"|\b(?P<special>constructor|receive|fallback)\s*\("
    r"|\b(?P<old>function)\s*\("
    r"|(?P<open>\{)|(?P<close>\})|(?P<end>;)|(?P<line>\n)"
)


@dataclass(frozen=True)
class Scope:
    kind: str  # contract | function
    name: str
    line_start: int
    line_end: int


@dataclass(frozen=True)
class Place:
    contract: str | None
    function: str | None
    text: str  # whitespace-normalized code without comments and string contents
    occurrence: int  # 1-based, among identical statements of the same function


class SourceIndex:
    """Scopes and statement texts of one source file, computed once in linear time."""

    def __init__(self, source: str, *, solidity: bool = True) -> None:
        code = strip_code(source)[0]
        self.lines = [" ".join(line.split()) for line in code.split("\n")]
        self.scopes = _scopes(code) if solidity else []

    @cached_property
    def _line_scopes(self) -> list[tuple[str | None, str | None]]:
        """Enclosing (contract, function) of every line; inner scopes overwrite outer ones."""
        out: list[list[str | None]] = [[None, None] for _ in self.lines]
        for scope in sorted(self.scopes, key=lambda s: s.line_start - s.line_end):  # widest first
            column = 0 if scope.kind == "contract" else 1
            for number in range(scope.line_start, min(scope.line_end, len(out)) + 1):
                out[number - 1][column] = scope.name
        return [(c, f) for c, f in out]

    @cached_property
    def _ordinals(self) -> list[int]:
        """For every line: how many identical lines of the same function precede it, plus one."""
        seen: Counter[tuple[str | None, str | None, str]] = Counter()
        out = []
        for scope, text in zip(self._line_scopes, self.lines, strict=True):
            seen[(*scope, text)] += 1
            out.append(seen[(*scope, text)])
        return out

    def place(self, line_start: int, line_end: int) -> Place | None:
        """``None`` when the cited lines do not exist in the file."""
        if not 1 <= line_start <= line_end <= len(self.lines):
            return None
        contract, function = self._line_scopes[line_start - 1]
        last = self._line_scopes[line_end - 1]
        contract = contract if contract == last[0] else None  # a span over several scopes belongs to none of them
        function = function if function == last[1] else None
        text = " ".join(t for t in self.lines[line_start - 1 : line_end] if t)
        return Place(contract, function, text, self._ordinals[line_start - 1])


def _scopes(code: str) -> list[Scope]:
    scopes: list[Scope] = []
    stack: list[tuple[str, str, int] | None] = []
    pending: tuple[str, str, int] | None = None
    line = 1
    for m in _TOKEN.finditer(code):
        kind = m.lastgroup
        if kind == "line":
            line += 1
        elif kind == "open":
            stack.append(pending)
            pending = None
        elif kind == "close":
            opened = stack.pop() if stack else None
            if opened is not None:
                scopes.append(Scope(opened[0], opened[1], opened[2], line))
        elif kind == "end":
            pending = None  # a declaration without a body
        elif m["name"]:
            if not stack:
                pending = ("contract", m["name"], line)
        elif not stack or (stack[-1] is not None and stack[-1][0] == "contract"):
            name = m["fname"] or m["special"] or "fallback"
            if pending is None:  # `function f(function(uint) external cb)` declares f only
                pending = ("function", name, line)
        line += m.group().count("\n") if kind != "line" else 0
    return scopes


def narrowest(locations: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The most precise location a tool gave: tools often list the whole function before the statement."""
    usable = [loc for loc in locations if loc.get("path")]
    return min(usable, key=lambda loc: int(loc["line_end"]) - int(loc["line_start"])) if usable else None


def digest(*parts: object) -> bytes:
    """Unambiguous hash of a list of values (length-prefixed, so no separator can be forged by source text)."""
    encoded = [("" if p is None else str(p)).encode() for p in parts]
    return hashlib.sha256(b"".join(len(p).to_bytes(8, "big") + p for p in encoded)).digest()
