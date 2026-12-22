"""EVM primitives without third-party dependencies: Keccak-256, addresses (EIP-55), selectors, topics, ABI words.

Keccak-256 here is the original Keccak (Ethereum), *not* NIST SHA3-256 (``hashlib.sha3_256`` uses different
padding). The implementation is the reference sponge construction; tests pin it to published vectors.
"""

from __future__ import annotations

import re
from typing import NewType

from sentinel.core.errors import ErrorClass, SentinelError

Address = NewType("Address", bytes)  # exactly 20 bytes

_MASK = (1 << 64) - 1
_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)  # fmt: skip
_ROT = (
    (0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61), (28, 55, 25, 21, 56), (27, 20, 39, 8, 14),
)  # fmt: skip


def _rol(value: int, shift: int) -> int:
    shift %= 64
    return ((value << shift) | (value >> (64 - shift))) & _MASK if shift else value


def _keccak_f(lanes: list[list[int]]) -> None:
    for rc in _RC:
        c = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                lanes[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(lanes[x][y], _ROT[x][y])
        for x in range(5):
            for y in range(5):
                lanes[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
        lanes[0][0] ^= rc


def _sponge_256(data: bytes, domain: int) -> bytes:
    """Keccak[c=512] sponge with 32-byte output. ``domain`` 0x01 = Keccak-256, 0x06 = NIST SHA3-256."""
    rate = 136
    padded = bytearray(data)
    padded.append(domain)
    while len(padded) % rate:
        padded.append(0)
    padded[-1] |= 0x80
    lanes = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            lanes[x][y] ^= int.from_bytes(block[8 * i : 8 * i + 8], "little")
        _keccak_f(lanes)
    out = bytearray()
    for i in range(4):  # 32 bytes = 4 lanes
        out += lanes[i % 5][i // 5].to_bytes(8, "little")
    return bytes(out)


def keccak256(data: bytes) -> bytes:
    return _sponge_256(data, 0x01)


# --- addresses ------------------------------------------------------------------------------------------------

_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def to_checksum(address: bytes) -> str:
    if len(address) != 20:
        raise SentinelError(ErrorClass.INVALID_INPUT, "address must be 20 bytes")
    lower = address.hex()
    digest = keccak256(lower.encode("ascii")).hex()
    return "0x" + "".join(ch.upper() if int(digest[i], 16) >= 8 else ch for i, ch in enumerate(lower))


def parse_address(text: str) -> Address:
    """Accept ``0x`` + 40 hex digits; a mixed-case value must carry a valid EIP-55 checksum."""
    if not isinstance(text, str) or not _ADDR_RE.fullmatch(text):
        raise SentinelError(ErrorClass.INVALID_INPUT, "address must be 0x followed by 40 hex digits")
    body = text[2:]
    raw = bytes.fromhex(body)
    if body != body.lower() and body != body.upper() and to_checksum(raw) != text:
        raise SentinelError(ErrorClass.INVALID_INPUT, "address has an invalid EIP-55 checksum")
    return Address(raw)


def is_zero_address(address: bytes) -> bool:
    return address == b"\x00" * 20


# --- ABI helpers ----------------------------------------------------------------------------------------------

_SIG_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\((.*)\)$")
_INT_BITS = "|".join(str(b) for b in range(8, 257, 8))
_TYPE_RE = re.compile(
    rf"^(?:address|bool|string|bytes(?:[1-9]|[12][0-9]|3[0-2])?|u?int(?:{_INT_BITS})?)(?:\[[0-9]*\])*$"
)


def canonical_signature(signature: str) -> str:
    """``name(type,type,...)`` with elementary Solidity types only (no names, no ``indexed``, no tuples)."""
    match = _SIG_RE.fullmatch(signature.strip())
    args = [a.strip() for a in match.group(2).split(",")] if match and match.group(2).strip() else []
    if match is None or not all(_TYPE_RE.fullmatch(a) for a in args):
        raise SentinelError(ErrorClass.INVALID_INPUT, f"not a canonical signature: {signature!r}")
    return f"{match.group(1)}({','.join(args)})"


def selector(signature: str) -> bytes:
    return keccak256(canonical_signature(signature).encode("ascii"))[:4]


def event_topic(signature: str) -> bytes:
    return keccak256(canonical_signature(signature).encode("ascii"))


def word(data: bytes, index: int) -> bytes:
    start = 32 * index
    if index < 0 or len(data) < start + 32:
        raise SentinelError(ErrorClass.INVALID_RESPONSE, f"ABI data too short for word {index}")
    return data[start : start + 32]


def word_to_address(value: bytes) -> Address:
    if len(value) != 32 or any(value[:12]):
        raise SentinelError(ErrorClass.INVALID_RESPONSE, "ABI word is not a left-padded address")
    return Address(value[12:])


def decode_address(data: bytes) -> Address:
    return word_to_address(word(data, 0))


def decode_address_array(data: bytes, *, max_items: int = 10_000) -> list[Address]:
    """Decode the return data of a function returning a single ``address[]``."""
    offset = int.from_bytes(word(data, 0), "big")
    if offset % 32 or offset > len(data) - 32:
        raise SentinelError(ErrorClass.INVALID_RESPONSE, "invalid dynamic array offset")
    base = offset // 32
    length = int.from_bytes(word(data, base), "big")
    if length > max_items:
        raise SentinelError(ErrorClass.INVALID_RESPONSE, f"array longer than {max_items} items")
    return [word_to_address(word(data, base + 1 + i)) for i in range(length)]


def hex_to_bytes(value: str, *, length: int | None = None) -> bytes:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise SentinelError(ErrorClass.INVALID_RESPONSE, "expected 0x-prefixed hex")
    body = value[2:]
    if len(body) % 2:
        body = "0" + body
    try:
        raw = bytes.fromhex(body)
    except ValueError:
        raise SentinelError(ErrorClass.INVALID_RESPONSE, "invalid hex") from None
    if length is not None and len(raw) != length:
        raise SentinelError(ErrorClass.INVALID_RESPONSE, f"expected {length} bytes, got {len(raw)}")
    return raw


def hex_to_int(value: str) -> int:
    if not isinstance(value, str) or not value.startswith("0x") or len(value) > 66:
        raise SentinelError(ErrorClass.INVALID_RESPONSE, "expected 0x-prefixed hex quantity")
    try:
        return int(value, 16)
    except ValueError:
        raise SentinelError(ErrorClass.INVALID_RESPONSE, "invalid hex quantity") from None
