"""Application settings (pydantic-settings, prefix ``SENTINEL_``).

Required settings fail fast at startup; optional provider/model secrets never do.
The repository-root ``.env`` (git-ignored) is read when present; real environment variables win.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[4]
BACKEND_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=REPO_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Literal["development", "test", "production"] = "development"
    database_url: SecretStr
    # ADR-036: PROJECT SENTINEL is operated for personal, non-commercial DeFi security research.
    usage_mode: Literal["personal_non_commercial_research", "commercial", "evaluation"] = (
        "personal_non_commercial_research"
    )
    artifact_root: Path = REPO_ROOT / "data" / "artifacts"
    compliance_registry_path: Path = REPO_ROOT / "config" / "compliance" / "registry.yaml"
    # Discovery configuration (version-controlled, reviewed via pull requests)
    providers_config_path: Path = REPO_ROOT / "config" / "providers.yaml"
    chain_data_dir: Path = REPO_ROOT / "config" / "chains" / "ethereum-lists"
    chains_enabled_path: Path = REPO_ROOT / "config" / "chains" / "enabled.yaml"
    seeds_dir: Path = REPO_ROOT / "config" / "discovery" / "seeds"
    confidence_rules_path: Path = REPO_ROOT / "config" / "discovery" / "confidence_rules.yaml"
    finding_rules_path: Path = REPO_ROOT / "config" / "findings" / "triage.yaml"  # ADR-040
    programs_dir: Path = REPO_ROOT / "config" / "programs"  # ADR-042: facts read from official programme pages
    frontend_dist: Path = REPO_ROOT / "frontend" / "dist"  # ADR-043: served by the API when it has been built
    validation_fixtures_dir: Path = REPO_ROOT / "fixtures" / "validation"  # ADR-041
    # Digest of the validation image, built and reviewed on the isolated tier. None means: no image exists.
    validation_image_digest: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    rpc_user_agent: str = "PROJECT-SENTINEL-discovery/0.4 (defensive research; read-only)"
    # "appcontainer" (Windows, ADR-045) runs the three pinned local tools below ``sandbox_dir`` and nothing else.
    sandbox_runtime: Literal["disabled", "appcontainer", "podman", "docker"] = "disabled"
    sandbox_dir: Path | None = None  # outside the repository; holds ``tools`` and the folders of running commands
    # ADR-046: Claude. Without a stored key and an accepted licence record nothing is sent, whatever is set here.
    ai_model: str = Field(default="claude-opus-5-6", pattern=r"^claude-[a-z0-9-]{3,60}$")
    ai_effort: Literal["low", "medium", "high", "xhigh", "max"] = "high"
    ai_run_limit_usd: float = Field(default=2.0, gt=0, le=100)
    ai_daily_limit_usd: float = Field(default=5.0, gt=0, le=1000)  # per UTC day, all runs together
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_json: bool = True

    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8000, ge=1, le=65535)
    allowed_hosts: tuple[str, ...] = ()  # further host names, e.g. of a TLS proxy; loopback names always work
    cookie_secure: bool = False
    session_idle_minutes: int = Field(default=30, ge=5, le=24 * 60)
    session_absolute_hours: int = Field(default=12, ge=1, le=7 * 24)
    login_max_failures: int = Field(default=5, ge=3, le=20)
    login_lockout_minutes: int = Field(default=15, ge=1, le=24 * 60)
    rate_limit_per_minute: int = Field(default=120, ge=10, le=10_000)
    password_min_length: int = Field(default=12, ge=12, le=128)

    worker_name: str = "dev-worker"
    worker_queues: tuple[str, ...] = ("core", "ingest", "ai", "maintenance")
    job_retry_base_seconds: float = Field(default=5.0, ge=0)
    job_retry_cap_seconds: float = Field(default=900.0, ge=0)
    job_stall_timeout_seconds: int = Field(default=300, ge=5)
    job_pending_redefer_seconds: int = Field(default=60, ge=1)
    worker_fetch_interval_seconds: float = Field(default=5.0, ge=0.1, le=60)
    worker_heartbeat_seconds: float = Field(default=10.0, ge=0.2, le=300)
    secrets_dir: Path | None = None  # stored credentials, one encrypted file per secret ref (ADR-044); optional

    @field_validator("usage_mode", mode="before")
    @classmethod
    def _usage_mode_case(cls, v: object) -> object:
        return v.strip().lower() if isinstance(v, str) else v  # PERSONAL_NON_COMMERCIAL_RESEARCH is accepted

    @field_validator("database_url")
    @classmethod
    def _postgres_only(cls, v: SecretStr) -> SecretStr:
        if not v.get_secret_value().startswith(("postgresql+psycopg://", "postgresql://")):
            raise ValueError("SENTINEL_DATABASE_URL must be a PostgreSQL URL (postgresql+psycopg://...)")
        return v

    @field_validator("worker_queues")
    @classmethod
    def _no_exec_on_disabled_sandbox(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        unknown = set(v) - {"core", "ingest", "ai", "maintenance", "exec"}
        if unknown:
            raise ValueError(f"unknown worker queues: {sorted(unknown)}")
        return v

    @model_validator(mode="after")
    def _environment_rules(self) -> Settings:
        if "exec" in self.worker_queues and self.sandbox_runtime == "disabled":
            raise ValueError("a worker may consume the 'exec' queue only with a configured sandbox runtime")
        if os.name == "nt" and self.sandbox_runtime not in ("disabled", "appcontainer"):
            raise ValueError(
                "containers are not available on the Windows development tier (ADR-034); "
                "SENTINEL_SANDBOX_RUNTIME must be 'disabled' or 'appcontainer'"
            )
        if self.sandbox_runtime == "appcontainer":
            if os.name != "nt":
                raise ValueError("SENTINEL_SANDBOX_RUNTIME=appcontainer exists on Windows only (ADR-045)")
            if self.sandbox_dir is None or not self.sandbox_dir.is_absolute():
                raise ValueError("SENTINEL_SANDBOX_RUNTIME=appcontainer needs an absolute SENTINEL_SANDBOX_DIR")
            if self.sandbox_dir.resolve().is_relative_to(REPO_ROOT):
                raise ValueError("SENTINEL_SANDBOX_DIR must be outside the repository")
        if self.job_stall_timeout_seconds < 3 * self.worker_heartbeat_seconds:
            raise ValueError("job_stall_timeout_seconds must be at least 3 x worker_heartbeat_seconds")
        loopback = self.api_host in ("127.0.0.1", "::1", "localhost")
        if self.usage_mode == "personal_non_commercial_research" and not loopback:
            raise ValueError(
                "personal non-commercial research mode keeps the API on localhost: third-party data "
                "(e.g. DefiLlama) may not be exposed through a public API or dashboard (ADR-036)"
            )
        if self.api_host not in ("127.0.0.1", "::1", "localhost") and not self.cookie_secure:
            raise ValueError("binding the API beyond localhost requires SENTINEL_COOKIE_SECURE=true (TLS)")
        if self.environment == "production" and not self.cookie_secure:
            raise ValueError("production requires SENTINEL_COOKIE_SECURE=true")
        return self

    @property
    def sqlalchemy_url(self) -> str:
        url = self.database_url.get_secret_value()
        return (
            url if url.startswith("postgresql+psycopg://") else url.replace("postgresql://", "postgresql+psycopg://", 1)
        )

    @property
    def libpq_url(self) -> str:
        """Connection string for psycopg / Procrastinate (no SQLAlchemy driver suffix)."""
        return self.sqlalchemy_url.replace("postgresql+psycopg://", "postgresql://", 1)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()  # values come from the environment / .env
