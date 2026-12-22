"""Identifier helpers. UUIDv7 (RFC 9562) for index locality; Python 3.13 has no ``uuid.uuid7``."""

from __future__ import annotations

import hashlib
import secrets
import time
import uuid


def uuid7() -> uuid.UUID:
    ts_ms = time.time_ns() // 1_000_000
    rand = int.from_bytes(secrets.token_bytes(10), "big")
    rand_a = (rand >> 62) & 0xFFF  # 12 bits
    rand_b = rand & ((1 << 62) - 1)  # 62 bits
    value = ((ts_ms & ((1 << 48) - 1)) << 80) | (0x7 << 76) | (rand_a << 64) | (0b10 << 62) | rand_b
    return uuid.UUID(int=value)


def new_token(nbytes: int = 32) -> str:
    """Opaque random token (URL-safe). Only its SHA-256 is ever stored."""
    return secrets.token_urlsafe(nbytes)


def sha256_bytes(value: str | bytes) -> bytes:
    data = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(data).digest()
