"""Contract addresses out of DefiLlama's public TVL adapters on GitHub.

An adapter is the small program with which DefiLlama adds up a project's TVL, so it names the contracts that hold the
money. The repository has no licence file. Sentinel therefore reads one file, takes the addresses (facts about a public
chain) and forgets the text: the code is never stored, shown, copied or run.

Two layouts exist: ``projects/<name>/index.js`` with one project per file, and ``registries/*.js`` with thousands of
projects per file, each under its own key. In a registry only the block of the wanted project is read.
"""

from __future__ import annotations

import re

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import parse_address
from sentinel.providers.rest import RestClient

REPOSITORY = "https://github.com/DefiLlama/DefiLlama-Adapters/blob/main/"
BASE_URL = "https://raw.githubusercontent.com/DefiLlama/DefiLlama-Adapters/main/"
_PATH_RE = re.compile(r"(?:projects|registries)/(?:[\w.\-]+/){0,4}[\w.\-]+\.(?:js|ts)")
_ADDRESS_RE = re.compile(r"(?<![0-9a-zA-Z])0x[0-9a-fA-F]{40}(?![0-9a-zA-Z])")
_TOKENS_RE = re.compile(r"//[^\n]*|/\*.*?\*/|'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"|`(?:\\.|[^`\\])*`", re.S)
_ZERO = b"\x00" * 20


def adapter_path(code_path: str | None, module: str | None) -> str | None:
    """Path inside the repository, from what DefiLlama states about a protocol."""
    path = (code_path or "").removeprefix(REPOSITORY)
    if not path and module:
        path = f"projects/{module}"
    return path if _PATH_RE.fullmatch(path) and ".." not in path else None


class LlamaAdaptersClient:
    def __init__(self, rest: RestClient) -> None:
        self._rest = rest
        self._files: dict[str, str | None] = {}  # one run asks for the same registry many times

    def addresses(self, path: str, module: str | None) -> list[bytes]:
        """Addresses in the order in which the adapter names them, without repeats."""
        if not _PATH_RE.fullmatch(path) or ".." in path:
            raise SentinelError(ErrorClass.POLICY_BLOCKED, "adapter path is not on the allowlist")
        if path not in self._files:
            self._files[path] = self._rest.get(
                BASE_URL + path, label=path, parse=lambda body: body.decode("utf-8", "replace")
            )
        text = self._files[path]
        if text is None:
            return []
        if path.startswith("registries/"):
            key = re.sub(r"(/index)?\.(js|ts)$", "", module or "")
            text = _entry(text, key) if key else ""
        return _addresses(text)


def _without_comments(text: str) -> str:
    return _TOKENS_RE.sub(lambda m: " " if m.group().startswith(("//", "/*")) else m.group(), text)


def _addresses(text: str) -> list[bytes]:
    found: dict[bytes, None] = {}
    for raw in _ADDRESS_RE.findall(_without_comments(text)):
        address = parse_address(raw.lower())
        if address != _ZERO:
            found[address] = None
    return list(found)


def _entry(text: str, key: str) -> str:
    """The value of one key of a registry: from its opening bracket to the matching one, blind to strings."""
    start = re.search(rf"""^[ \t]*(['"]?){re.escape(key)}\1\s*:\s*(?=[{{\[(])""", text, re.M)
    if start is None:
        return ""
    depth = 0
    for match in re.finditer(rf"{_TOKENS_RE.pattern}|[{{}}\[\]()]", text[start.end() :], re.S):
        if match.group() in "{[(":
            depth += 1
        elif match.group() in "}])":
            depth -= 1
            if depth == 0:
                return text[start.end() : start.end() + match.end()]
    return ""
