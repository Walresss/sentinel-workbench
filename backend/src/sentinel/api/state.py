"""Process-wide API wiring, built once by the app factory and stored on ``app.state.sentinel``."""

from __future__ import annotations

from dataclasses import dataclass, field

from procrastinate import App
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from sentinel.api.ratelimit import FixedWindowLimiter
from sentinel.compliance.registry import Registry
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.config import Settings
from sentinel.sandbox import SandboxRunner
from sentinel.secrets import ChainSecretProvider


@dataclass
class AppState:
    settings: Settings
    engine: Engine
    factory: sessionmaker[Session]
    queue_app: App
    sandbox: SandboxRunner
    artifacts: FilesystemArtifactStore
    registry: Registry
    alembic_heads: frozenset[str]
    secrets: ChainSecretProvider
    limiter: FixedWindowLimiter = field(default_factory=FixedWindowLimiter)
    registry_sync_error: str | None = None
    provider_sync_error: str | None = None

    @property
    def session_cookie(self) -> str:
        # The __Host- prefix requires Secure; plain HTTP on localhost (development) cannot use it.
        return "__Host-sentinel_session" if self.settings.cookie_secure else "sentinel_session"

    @property
    def csrf_cookie(self) -> str:
        return "__Host-sentinel_csrf" if self.settings.cookie_secure else "sentinel_csrf"
