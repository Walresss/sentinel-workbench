"""Provider configuration as an administrator may see and change it (ADR-022, ADR-043).

A credential goes in and never comes out: it is written encrypted to the secrets directory of this machine, and every
answer says only whether one exists, where it comes from and how it is stored. Which providers exist, their limits and
whether they are enabled stay in ``config/providers.yaml``. A provider that the licence policy blocks gets no
credential and is never looked up.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlsplit

from pydantic import SecretStr
from sqlalchemy.orm import Session

from sentinel.audit import service as audit
from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal, require_user
from sentinel.compliance.policy import PolicyEngine, UsageMode
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import ProviderConfig
from sentinel.db.repositories import ProviderRepository
from sentinel.providers.etherscan import KEY_RE
from sentinel.providers.status import ProviderStatusService, purpose_of
from sentinel.secrets import ChainSecretProvider, FileSecretProvider
from sentinel.secrets.protect import can_encrypt

_MAX_LENGTH = 2048
_PRINTABLE = re.compile(r"[\x21-\x7e]+")
_NOTES: dict[str | None, str] = {
    None: "If you store one, Windows encrypts it for the account that runs Sentinel. It is never shown again.",
    "encrypted": "Encrypted by Windows for the account that runs Sentinel. It is never shown again.",
    "plain": "Stored as readable text. Store it again to encrypt it, or run `python -m sentinel.cli secrets-encrypt`.",
    "unreadable": "A stored credential exists, but the account that runs Sentinel cannot decrypt it. Store it again.",
}


@dataclass(frozen=True)
class ProviderSetting:
    provider_id: str
    adapter: str
    capabilities: list[str]
    chain_id: int | None
    component_id: str
    enabled: bool
    priority: int
    rate_limit_per_sec: float | None
    daily_quota: int | None
    timeout_ms: int | None
    public_endpoint: str | None  # host of an endpoint that is no secret
    secret_name: str | None
    secret_source: str | None  # env, file; None: not set, or not looked up because the policy blocks the provider
    secret_protection: str | None  # of a stored file: encrypted, plain, unreadable
    can_save_secret: bool
    secret_note: str
    status: str
    reason: str
    how_to_enable: str | None
    last_health_at: datetime | None
    last_health_status: str | None


class ProviderSettingsService:
    def __init__(self, session: Session, secrets: ChainSecretProvider, usage_mode: UsageMode) -> None:
        self._s = session
        self._repo = ProviderRepository(session)
        self._secrets = secrets
        self._mode = usage_mode

    def all(self) -> list[ProviderSetting]:
        return [self._setting(row) for row in self._repo.search()]

    def _setting(self, row: ProviderConfig) -> ProviderSetting:
        state = ProviderStatusService(self._s, self._secrets).state(row, "", self._mode)
        source, problem = self._secret_state(row)
        looked_up = source == "file" or (source is None and problem is None)
        protection = (
            self._store.protection(row.url_secret_ref) if looked_up and self._store and row.url_secret_ref else None
        )
        return ProviderSetting(
            provider_id=row.id,
            adapter=row.adapter,
            capabilities=list(row.capabilities),
            chain_id=row.chain_id,
            component_id=row.component_id,
            enabled=row.enabled,
            priority=row.priority,
            rate_limit_per_sec=float(row.rate_limit_per_sec) if row.rate_limit_per_sec is not None else None,
            daily_quota=row.daily_quota,
            timeout_ms=row.timeout_ms,
            public_endpoint=urlsplit(row.base_url).hostname if row.base_url else None,
            secret_name=row.url_secret_ref,
            secret_source=source,
            secret_protection=protection,
            can_save_secret=problem is None,
            secret_note=problem or _NOTES[protection],
            status=state.status,
            reason=state.reason,
            how_to_enable=state.how_to_enable,
            last_health_at=row.last_health_at,
            last_health_status=row.last_health_status,
        )

    def _secret_state(self, row: ProviderConfig) -> tuple[str | None, str | None]:
        """(where the secret comes from, why none can be saved)."""
        if row.url_secret_ref is None:
            return None, "This provider needs no credential."
        decision = PolicyEngine(self._s).evaluate(row.component_id, self._mode, purpose_of(row))
        if not decision.allowed:
            return None, f"The licence policy blocks this provider: {decision.reason}"
        source = self._secrets.source(row.url_secret_ref)
        if source == "env":
            return source, "Set by an environment variable, which always wins. Change it there."
        if self._store is None:
            return source, "No secrets directory is configured (SENTINEL_SECRETS_DIR)."
        if not can_encrypt():
            return source, "Credentials can be stored encrypted on Windows only. Use an environment variable here."
        return source, None

    @property
    def _store(self) -> FileSecretProvider | None:
        return self._secrets.file_store

    def save(self, provider_id: str, value: SecretStr, *, principal: Principal) -> ProviderSetting:
        by = require_user(self._s, principal, Permission.PROVIDERS_MANAGE)
        row, store, ref = self._writable(provider_id)
        store.put(ref, _CHECKS.get(row.adapter, _endpoint)(value))
        self._audit(by, "provider.secret_saved", row)
        return self._setting(row)

    def remove(self, provider_id: str, *, principal: Principal) -> ProviderSetting:
        by = require_user(self._s, principal, Permission.PROVIDERS_MANAGE)
        row, store, ref = self._writable(provider_id)
        if not store.delete(ref):
            raise SentinelError(ErrorClass.NOT_FOUND, "no credential is stored for this provider")
        self._audit(by, "provider.secret_removed", row)
        return self._setting(row)

    def _writable(self, provider_id: str) -> tuple[ProviderConfig, FileSecretProvider, str]:
        row = self._repo.get(provider_id)
        if row is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "provider not found")
        _, problem = self._secret_state(row)
        if problem is not None or self._store is None or row.url_secret_ref is None:
            raise SentinelError(ErrorClass.CONFLICT, problem or "no credential can be saved here")
        return row, self._store, row.url_secret_ref

    def _audit(self, by: object, action: str, row: ProviderConfig) -> None:
        audit.record(
            self._s, actor_type="user", actor_id=by, action=action, object_type="provider_config",  # type: ignore[arg-type]
            object_id=row.id, details={"reference": row.url_secret_ref},
        )  # fmt: skip


def _api_key(value: SecretStr) -> str:
    key = value.get_secret_value().strip()
    if not key.startswith("sk-ant-") or len(key) > 512 or not _PRINTABLE.fullmatch(key):
        raise SentinelError(ErrorClass.INVALID_INPUT, "this is not an Anthropic API key; it starts with sk-ant-")
    return key


def _etherscan_key(value: SecretStr) -> str:
    key = value.get_secret_value().strip()
    if not KEY_RE.fullmatch(key):
        raise SentinelError(
            ErrorClass.INVALID_INPUT, "this is not an Etherscan API key; it has only letters and digits"
        )
    return key


def _endpoint(value: SecretStr) -> str:
    """All other credentials are endpoint addresses. Errors never repeat the value."""
    url = value.get_secret_value().strip()
    if not url or len(url) > _MAX_LENGTH or not _PRINTABLE.fullmatch(url):
        raise SentinelError(ErrorClass.INVALID_INPUT, "the endpoint must be one printable address without spaces")
    try:
        parts = urlsplit(url)
        host, _ = parts.hostname, parts.port
    except ValueError:
        host, parts = None, None
    if parts is None or not host or parts.scheme not in ("https", "http"):
        raise SentinelError(ErrorClass.INVALID_INPUT, "the endpoint must be a complete https address")
    if parts.scheme == "http" and not _loopback(host):
        raise SentinelError(ErrorClass.INVALID_INPUT, "http is accepted only for a node on this machine; use https")
    return url


_CHECKS = {"anthropic": _api_key, "etherscan": _etherscan_key}


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False
