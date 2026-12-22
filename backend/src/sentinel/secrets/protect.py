"""Encryption of stored credentials with the Windows Data Protection API (ADR-044).

Windows derives the key from the account that is signed in and keeps it; Sentinel never sees or stores a key. A copied
file, a backup or another account on this machine cannot be decrypted. What it does not stop: a program that runs as
the same Windows account can ask Windows to decrypt, exactly as Sentinel does.

The reference name is part of the encryption, so the value of one provider cannot be passed off as that of another.
"""

from __future__ import annotations

import base64
import binascii
import ctypes
from typing import Any

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.platform import IS_WINDOWS

PREFIX = "sentinel-dpapi-v1:"
_NO_PROMPT = 0x1  # never show a Windows dialog


class _Blob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.c_void_p)]


def can_encrypt() -> bool:
    return IS_WINDOWS


def is_encrypted(text: str) -> bool:
    return text.startswith(PREFIX)


def encrypt(ref: str, value: str) -> str:
    if not can_encrypt():
        raise SentinelError(ErrorClass.NOT_CONFIGURED, "credentials can be stored encrypted on Windows only")
    data = _call("CryptProtectData", value.encode("utf-8"), ref)
    if data is None:
        raise SentinelError(ErrorClass.NOT_CONFIGURED, "Windows could not encrypt the credential")
    return PREFIX + base64.b64encode(data).decode("ascii")


def decrypt(ref: str, text: str) -> str | None:
    """None: not encrypted by this Windows account for this reference, or damaged."""
    if not can_encrypt() or not is_encrypted(text):
        return None
    try:
        data = _call("CryptUnprotectData", base64.b64decode(text[len(PREFIX) :], validate=True), ref)
        return None if data is None else data.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None


def _call(function: str, data: bytes, ref: str) -> bytes | None:
    crypt32: Any = ctypes.WinDLL("crypt32")
    kernel32: Any = ctypes.WinDLL("kernel32")
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    purpose = b"project-sentinel:" + ref.encode("ascii")
    source_buffer = ctypes.create_string_buffer(data, len(data))
    purpose_buffer = ctypes.create_string_buffer(purpose, len(purpose))
    source = _Blob(len(data), ctypes.cast(source_buffer, ctypes.c_void_p))
    extra = _Blob(len(purpose), ctypes.cast(purpose_buffer, ctypes.c_void_p))
    result = _Blob()
    done = getattr(crypt32, function)(
        ctypes.byref(source), None, ctypes.byref(extra), None, None, _NO_PROMPT, ctypes.byref(result)
    )
    if not done:
        return None
    try:
        return ctypes.string_at(result.data, result.size) if result.size else b""
    finally:
        kernel32.LocalFree(result.data)
