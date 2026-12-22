"""Argon2id password hashing via pwdlib (FastAPI's recommended library)."""

from __future__ import annotations

from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

_hasher = PasswordHash((Argon2Hasher(),))
# Verified against when the username does not exist, so timing does not reveal valid usernames.
_DUMMY_HASH = _hasher.hash("sentinel-dummy-password-for-timing")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> tuple[bool, str | None]:
    """Return (valid, updated_hash_or_None)."""
    if password_hash is None:
        _hasher.verify(password, _DUMMY_HASH)
        return False, None
    return _hasher.verify_and_update(password, password_hash)


def check_password_policy(password: str, *, min_length: int, username: str) -> None:
    if len(password) < min_length:
        raise ValueError(f"password must be at least {min_length} characters")
    if len(password) > 256:
        raise ValueError("password is too long")
    if username.lower() in password.lower():
        raise ValueError("password must not contain the username")
