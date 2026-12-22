"""Pure bytecode inspection (no execution): Solidity CBOR metadata trailer, EIP-1167 minimal proxies, proxy slots.

Everything here parses bytes; nothing interprets or runs code. Inputs are untrusted: every decoder is bounded and
returns ``None`` instead of raising on malformed data.
"""

from __future__ import annotations

from dataclasses import dataclass

from sentinel.core.evm import keccak256

# EIP-1967 slots are keccak256(label) - 1; EIP-1822 (UUPS, "PROXIABLE") is keccak256(label).
EIP1967_IMPLEMENTATION_SLOT = (int.from_bytes(keccak256(b"eip1967.proxy.implementation")) - 1).to_bytes(32)
EIP1967_ADMIN_SLOT = (int.from_bytes(keccak256(b"eip1967.proxy.admin")) - 1).to_bytes(32)
EIP1967_BEACON_SLOT = (int.from_bytes(keccak256(b"eip1967.proxy.beacon")) - 1).to_bytes(32)
EIP1822_PROXIABLE_SLOT = keccak256(b"PROXIABLE")
BEACON_IMPLEMENTATION_SELECTOR = keccak256(b"implementation()")[:4]  # IBeacon.implementation(), view

_EIP1167_PREFIX = bytes.fromhex("363d3d373d3d3d363d73")
_EIP1167_SUFFIX = bytes.fromhex("5af43d82803e903d91602b57fd5bf3")
_EIP7511_PREFIX = bytes.fromhex("365f5f375f5f365f73")  # PUSH0 variant of the minimal proxy
_EIP7511_SUFFIX = bytes.fromhex("5af43d5f5f3e5f3d91602a57fd5bf3")
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


@dataclass(frozen=True)
class CborMetadata:
    solc_version: str | None  # "0.8.20" (release) or the nightly text
    ipfs: bytes | None  # multihash (0x1220 + sha256), as embedded
    bzzr: bytes | None  # swarm hash (bzzr0/bzzr1)
    experimental: bool
    length: int  # bytes of the CBOR map (without the 2-byte length suffix)

    @property
    def metadata_hash(self) -> bytes | None:
        return self.ipfs or self.bzzr

    @property
    def ipfs_cid(self) -> str | None:
        return base58(self.ipfs) if self.ipfs else None


def base58(data: bytes) -> str:
    number = int.from_bytes(data)
    out = ""
    while number:
        number, rem = divmod(number, 58)
        out = _B58[rem] + out
    return "1" * (len(data) - len(data.lstrip(b"\x00"))) + out


class _Cbor:
    """Minimal CBOR reader for the metadata map: unsigned ints, byte/text strings, maps, true/false."""

    def __init__(self, data: bytes) -> None:
        self.data, self.pos = data, 0

    def _take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError("truncated")
        chunk = self.data[self.pos : self.pos + n]
        self.pos += n
        return chunk

    def _length(self, info: int) -> int:
        if info < 24:
            return info
        if info in (24, 25, 26):
            return int.from_bytes(self._take({24: 1, 25: 2, 26: 4}[info]))
        raise ValueError("unsupported length")

    def item(self, depth: int = 0) -> object:
        if depth > 4:
            raise ValueError("too deep")
        head = self._take(1)[0]
        major, info = head >> 5, head & 0x1F
        if major == 0:
            return self._length(info)
        if major == 2:
            return self._take(self._length(info))
        if major == 3:
            return self._take(self._length(info)).decode("utf-8")
        if major == 5:
            size = self._length(info)
            if size > 16:
                raise ValueError("map too large")
            out: dict[str, object] = {}
            for _ in range(size):
                key = self.item(depth + 1)
                if not isinstance(key, str):
                    raise ValueError("non-text key")
                out[key] = self.item(depth + 1)
            return out
        if major == 7 and info in (20, 21):
            return info == 21
        raise ValueError("unsupported CBOR item")


def cbor_metadata(runtime: bytes) -> CborMetadata | None:
    """Decode the compiler metadata trailer appended by solc/vyper (``<cbor map><2-byte length>``)."""
    if len(runtime) < 4:
        return None
    length = int.from_bytes(runtime[-2:])
    if length == 0 or length > 256 or length + 2 > len(runtime):
        return None
    reader = _Cbor(runtime[-2 - length : -2])
    try:
        decoded = reader.item()
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(decoded, dict) or reader.pos != length:
        return None
    solc = decoded.get("solc")
    version = (
        ".".join(str(b) for b in solc)
        if isinstance(solc, bytes) and len(solc) == 3
        else solc[:60]
        if isinstance(solc, str)
        else None
    )
    ipfs = decoded.get("ipfs")
    bzzr = decoded.get("bzzr1") or decoded.get("bzzr0")
    if version is None and not isinstance(ipfs, bytes) and not isinstance(bzzr, bytes):
        return None  # a valid CBOR map, but not compiler metadata
    return CborMetadata(
        solc_version=version,
        ipfs=ipfs if isinstance(ipfs, bytes) and len(ipfs) <= 64 else None,
        bzzr=bzzr if isinstance(bzzr, bytes) and len(bzzr) <= 64 else None,
        experimental=decoded.get("experimental") is True,
        length=length,
    )


def minimal_proxy_target(runtime: bytes) -> bytes | None:
    """EIP-1167 (and the PUSH0 variant) minimal proxy: the 20-byte delegate target, else ``None``."""
    for prefix, suffix in ((_EIP1167_PREFIX, _EIP1167_SUFFIX), (_EIP7511_PREFIX, _EIP7511_SUFFIX)):
        if len(runtime) == len(prefix) + 20 + len(suffix) and runtime.startswith(prefix) and runtime.endswith(suffix):
            return runtime[len(prefix) : len(prefix) + 20]
    return None


def slot_address(word: bytes) -> bytes | None:
    """An address stored in a 32-byte slot (left-padded); ``None`` for zero or for non-address values."""
    if len(word) != 32 or word[:12] != b"\x00" * 12 or word[12:] == b"\x00" * 20:
        return None
    return word[12:]
