"""Which pinned release of solc fits a source version. Pure functions; nothing is started here.

A recorded release is taken literally: another compiler would describe other code than the one that was deployed.
Without a record the ``pragma`` lines of the files decide.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

Version = tuple[int, int, int]
_RECORDED = re.compile(r"v?(\d+\.\d+\.\d+)(?:\+commit\.[0-9a-f]+)?(?:\.[\w.]+)?")  # not a nightly build
_PART = r"(\d+|[xX*])"
_TERM = re.compile(rf"\s*(\^|~|>=|<=|>|<|=)?\s*v?{_PART}(?:\.{_PART})?(?:\.{_PART})?(?=\s|$|[\^~<>=])")
_NO_LIMIT: Version = (10**6, 0, 0)


def recorded(text: str) -> str | None:
    """``0.8.20`` out of ``v0.8.20+commit.a1b79de6``; None if it is not a published release."""
    match = _RECORDED.fullmatch(text.strip())
    return match[1] if match else None


def number(text: str) -> Version:
    major, minor, patch = (int(part) for part in text.split("."))
    return major, minor, patch


def _range(operator: str, parts: tuple[str | None, ...]) -> tuple[Version, Version]:
    """[from, to) of one term. ``0.8`` and ``0.8.x`` mean every 0.8 release."""
    known: list[int] = []
    for part in parts:
        if part is None or not part.isdigit():
            break
        known.append(int(part))
    if not known:
        return (0, 0, 0), _NO_LIMIT
    low: Version = (known[0], known[1] if len(known) > 1 else 0, known[2] if len(known) > 2 else 0)
    after: Version = (low[0] + 1, 0, 0) if len(known) == 1 else (low[0], low[1] + 1, 0)  # the next one behind the group
    if len(known) == 3:
        after = (low[0], low[1], low[2] + 1)
    match operator:
        case ">=":
            return low, _NO_LIMIT
        case ">":
            return after, _NO_LIMIT
        case "<":
            return (0, 0, 0), low
        case "<=":
            return (0, 0, 0), after
        case "~":
            return low, (low[0] + 1, 0, 0) if len(known) == 1 else (low[0], low[1] + 1, 0)
        case "^" if low[0] > 0 or len(known) == 1:
            return low, (low[0] + 1, 0, 0)
        case "^" if low[1] > 0 or len(known) == 2:
            return low, (0, low[1] + 1, 0)
        case _:
            return low, after


def allows(pragma: str, version: Version) -> bool | None:
    """Whether ``pragma solidity <pragma>`` accepts this release; None if the text is not understood."""
    accepted = False
    for alternative in pragma.replace('"', "").replace("'", "").split("||"):
        between = re.fullmatch(r"\s*v?([\d.xX*]+)\s+-\s+v?([\d.xX*]+)\s*", alternative)
        text = f">={between[1]} <={between[2]}" if between else alternative
        position, terms = 0, []
        while match := _TERM.match(text, position):
            terms.append(_range(match[1] or "=", match.groups()[1:]))
            position = match.end()
        if not terms or text[position:].strip():
            return None
        accepted = accepted or all(low <= version < high for low, high in terms)
    return accepted


def choose(pragmas: Iterable[str], releases: Iterable[str], preferred: str) -> str | None:
    """The preferred release if all pragmas accept it, else the newest that they accept; None if there is none.

    A pragma that is not understood does not exclude a release. The compiler has the last word on it anyway.
    """
    wanted = sorted(set(pragmas))
    fitting = [r for r in releases if all(allows(pragma, number(r)) is not False for pragma in wanted)]
    if preferred in fitting:
        return preferred
    return max(fitting, key=number, default=None)
