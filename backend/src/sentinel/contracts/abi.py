"""ABI management: validation, canonical signatures, selectors/topics and a mutability summary (pure functions).

ABIs come from verified-source providers or operator uploads and are untrusted data: size- and shape-limited,
names are plain identifiers, types are checked against the Solidity ABI grammar (tuples via ``components``).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import keccak256

MAX_ABI_BYTES = 2 * 1024 * 1024
MAX_ABI_ENTRIES = 2000
_KINDS = {"function", "constructor", "event", "error", "fallback", "receive"}
_MUTABILITY = {"pure", "view", "nonpayable", "payable"}
_NAME_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]{0,127}$")
_INT_BITS = "|".join(str(b) for b in range(8, 257, 8))
_BASE_RE = re.compile(
    rf"^(?:address|bool|string|function|bytes(?:[1-9]|[12][0-9]|3[0-2])?|u?int(?:{_INT_BITS})?"
    r"|u?fixed(?:\d+x\d+)?)((?:\[\d*\])*)$"
)
_TUPLE_RE = re.compile(r"^tuple((?:\[\d*\])*)$")


@dataclass(frozen=True)
class AbiItem:
    kind: str
    name: str | None
    signature: str | None
    selector: str | None  # 4-byte selector (functions, errors) or 32-byte topic (events), 0x hex
    mutability: str | None
    anonymous: bool = False


@dataclass
class AbiSummary:
    items: list[AbiItem] = field(default_factory=list)

    @property
    def functions(self) -> list[AbiItem]:
        return [i for i in self.items if i.kind == "function"]

    def as_dict(self) -> dict[str, Any]:
        funcs = self.functions
        return {
            "entries": len(self.items),
            "functions": [i.__dict__ for i in funcs],
            "events": [i.__dict__ for i in self.items if i.kind == "event"],
            "errors": [i.__dict__ for i in self.items if i.kind == "error"],
            "has_constructor": any(i.kind == "constructor" for i in self.items),
            "has_fallback": any(i.kind == "fallback" for i in self.items),
            "has_receive": any(i.kind == "receive" for i in self.items),
            "state_changing_functions": sum(1 for i in funcs if i.mutability in ("nonpayable", "payable")),
            "read_only_functions": sum(1 for i in funcs if i.mutability in ("view", "pure")),
            "payable_functions": sum(1 for i in funcs if i.mutability == "payable"),
        }


def _bad(message: str) -> SentinelError:
    return SentinelError(ErrorClass.INVALID_INPUT, f"invalid ABI: {message}")


def canonical_type(param: Any, depth: int = 0) -> str:
    if depth > 8 or not isinstance(param, dict) or not isinstance(param.get("type"), str):
        raise _bad("parameter without a valid type")
    kind = param["type"]
    tuple_match = _TUPLE_RE.fullmatch(kind)
    if tuple_match:
        components = param.get("components")
        if not isinstance(components, list) or len(components) > 64:
            raise _bad("tuple without components")
        return "(" + ",".join(canonical_type(c, depth + 1) for c in components) + ")" + tuple_match.group(1)
    if not _BASE_RE.fullmatch(kind):
        raise _bad(f"unknown type {kind[:40]!r}")
    if "[" in kind:
        return _normalize_array(kind)
    text: str = kind
    return _ALIASES.get(text, text)


_ALIASES = {"uint": "uint256", "int": "int256"}


def _normalize_array(kind: str) -> str:
    base, _, rest = kind.partition("[")
    return _ALIASES.get(base, base) + "[" + rest


def _params(entry: dict[str, Any], key: str) -> list[Any]:
    value = entry.get(key, [])
    if not isinstance(value, list) or len(value) > 64:
        raise _bad(f"{key} must be a list of at most 64 parameters")
    return value


def parse_abi(raw: Any) -> tuple[list[dict[str, Any]], AbiSummary]:
    """Validate an ABI (JSON text or already-parsed list); returns (normalized ABI, summary)."""
    if isinstance(raw, str | bytes):
        if len(raw) > MAX_ABI_BYTES:
            raise _bad(f"larger than {MAX_ABI_BYTES} bytes")
        try:
            raw = json.loads(raw)
        except ValueError:
            raise _bad("not JSON") from None
    if not isinstance(raw, list) or len(raw) > MAX_ABI_ENTRIES:
        raise _bad(f"must be a JSON array of at most {MAX_ABI_ENTRIES} entries")
    summary = AbiSummary()
    for entry in raw:
        if not isinstance(entry, dict):
            raise _bad("entries must be objects")
        kind = entry.get("type", "function")
        if kind not in _KINDS:
            raise _bad(f"unknown entry type {str(kind)[:20]!r}")
        name = entry.get("name")
        mutability = entry.get("stateMutability")
        if mutability is None and kind in ("function", "fallback", "constructor"):
            mutability = "view" if entry.get("constant") else ("payable" if entry.get("payable") else "nonpayable")
        if mutability is not None and mutability not in _MUTABILITY:
            raise _bad(f"unknown stateMutability {str(mutability)[:20]!r}")
        if kind in ("function", "event", "error"):
            if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
                raise _bad(f"{kind} without a valid name")
            types = ",".join(canonical_type(p) for p in _params(entry, "inputs"))
            signature = f"{name}({types})"
            digest = keccak256(signature.encode())
            selector = "0x" + (digest.hex() if kind == "event" else digest[:4].hex())
            for out in _params(entry, "outputs"):
                canonical_type(out)
            anonymous = bool(entry.get("anonymous")) if kind == "event" else False
            summary.items.append(
                AbiItem(
                    kind,
                    name,
                    signature,
                    None if anonymous else selector,
                    mutability if kind == "function" else None,
                    anonymous,
                )
            )
        else:
            for p in _params(entry, "inputs"):
                canonical_type(p)
            summary.items.append(AbiItem(kind, None, None, None, mutability))
    return list(raw), summary
