"""Environment and file secret providers.

- ``EnvSecretProvider``: ``SENTINEL_SECRET__<REF_UPPER>``.
- ``FileSecretProvider``: one file per ref in a directory (``/run/secrets`` on Linux tiers; on Windows a user-only
  directory). Sentinel writes encrypted files only (``secrets.protect``). Readable files that a person or a deployment
  put there still work and are reported as such.
Every value returned is registered with the log redactor before it leaves this module.
"""

from __future__ import annotations

import logging
import os
import re
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

from pydantic import SecretStr

from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.logging import register_secret
from sentinel.secrets import protect

logger = logging.getLogger("sentinel.secrets")
Protection = Literal["encrypted", "plain", "unreadable"]

_REF_RE = re.compile(r"^[a-z0-9][a-z0-9_]{0,63}$")
_ENV_PREFIX = "SENTINEL_SECRET__"
_MAX_FILE_BYTES = 64 * 1024


def validate_ref(ref: str) -> str:
    if not _REF_RE.fullmatch(ref):
        raise SentinelError(ErrorClass.INVALID_INPUT, "invalid secret reference name")
    return ref


@dataclass(frozen=True)
class SecretStatus:
    ref: str
    configured: bool
    source: str


class SecretProvider(Protocol):
    name: str

    def get(self, ref: str) -> SecretStr | None: ...

    def describe(self) -> list[SecretStatus]: ...


class EnvSecretProvider:
    name = "env"

    def __init__(self, environ: Mapping[str, str] | None = None) -> None:
        self._environ = environ if environ is not None else os.environ

    def get(self, ref: str) -> SecretStr | None:
        value = self._environ.get(_ENV_PREFIX + validate_ref(ref).upper())
        if not value:
            return None
        register_secret(value)
        return SecretStr(value)

    def describe(self) -> list[SecretStatus]:
        return [
            SecretStatus(ref=key[len(_ENV_PREFIX) :].lower(), configured=bool(val), source=self.name)
            for key, val in sorted(self._environ.items())
            if key.startswith(_ENV_PREFIX)
        ]


class FileSecretProvider:
    name = "file"

    def __init__(self, directory: Path) -> None:
        self._dir = directory

    def _read(self, ref: str) -> tuple[str | None, Protection | None]:
        """(value, how it is stored). (None, None): nothing is stored."""
        path = self._dir / validate_ref(ref)
        try:
            if not path.is_file() or path.stat().st_size > _MAX_FILE_BYTES:
                return None, None
            text = path.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError):
            return None, None
        if not text:
            return None, None
        if not protect.is_encrypted(text):
            return text, "plain"
        value = protect.decrypt(ref, text)
        return (value, "encrypted") if value else (None, "unreadable")

    def get(self, ref: str) -> SecretStr | None:
        value, protection = self._read(ref)
        if value is None:
            if protection == "unreadable":
                logger.warning("a stored credential cannot be decrypted by this account", extra={"reference": ref})
            return None
        register_secret(value)
        return SecretStr(value)

    def protection(self, ref: str) -> Protection | None:
        return self._read(ref)[1]

    def encrypt_stored(self) -> list[str]:
        """Encrypt readable files in place. Returns the names of the converted references."""
        converted = []
        for status in self.describe():
            value, protection = self._read(status.ref)
            if value is not None and protection == "plain":
                self.put(status.ref, value)
                converted.append(status.ref)
        return converted

    def put(self, ref: str, value: str) -> None:
        """Encrypt the value and replace the stored one in one step. The directory must exist."""
        path = self._dir / validate_ref(ref)
        register_secret(value)
        data = protect.encrypt(ref, value).encode("ascii")
        if len(data) > _MAX_FILE_BYTES:
            raise SentinelError(ErrorClass.INVALID_INPUT, "the credential is too long")
        draft = self._dir / f".{ref}.{secrets.token_hex(8)}"  # never a valid reference name
        try:
            descriptor = os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as file:
                file.write(data)
            os.replace(draft, path)
        except OSError as exc:
            draft.unlink(missing_ok=True)
            raise SentinelError(
                ErrorClass.NOT_CONFIGURED, f"the secrets directory is not writable ({type(exc).__name__})"
            ) from None

    def delete(self, ref: str) -> bool:
        path = self._dir / validate_ref(ref)
        try:
            path.unlink()
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise SentinelError(
                ErrorClass.NOT_CONFIGURED, f"the secrets directory is not writable ({type(exc).__name__})"
            ) from None
        return True

    def describe(self) -> list[SecretStatus]:
        if not self._dir.is_dir():
            return []
        return [
            SecretStatus(ref=p.name, configured=True, source=self.name)
            for p in sorted(self._dir.iterdir())
            if p.is_file() and _REF_RE.fullmatch(p.name)
        ]


class ChainSecretProvider:
    """First provider that has the secret wins (resolution order is configuration)."""

    name = "chain"

    def __init__(self, providers: Sequence[SecretProvider]) -> None:
        self._providers = list(providers)

    def get(self, ref: str) -> SecretStr | None:
        for provider in self._providers:
            value = provider.get(ref)
            if value is not None:
                return value
        return None

    def source(self, ref: str) -> str | None:
        """Name of the provider that has the secret, never the secret."""
        return next((p.name for p in self._providers if p.get(ref) is not None), None)

    @property
    def file_store(self) -> FileSecretProvider | None:
        return next((p for p in self._providers if isinstance(p, FileSecretProvider)), None)

    def describe(self) -> list[SecretStatus]:
        return [status for provider in self._providers for status in provider.describe()]


def build_secret_provider(settings: Settings) -> ChainSecretProvider:
    providers: list[SecretProvider] = [EnvSecretProvider()]
    if settings.secrets_dir is not None:
        providers.append(FileSecretProvider(settings.secrets_dir))
    return ChainSecretProvider(providers)
