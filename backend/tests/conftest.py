"""Shared fixtures.

Integration tests use a real PostgreSQL server (the Windows development server started by
``scripts/dev/Start-DevDatabase.ps1``). Each test session creates a fresh database ``sentinel_test_<random>``,
migrates it with Alembic, and drops it afterwards. If the server is unreachable the integration tests *fail*;
they are not skipped silently.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg
import pytest
import yaml
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from sqlalchemy.orm import Session, sessionmaker

from sentinel.api.app import create_app
from sentinel.auth.service import AuthService
from sentinel.core.config import BACKEND_ROOT, REPO_ROOT, Settings, get_settings
from sentinel.db.session import make_engine, make_session_factory, transaction
from sentinel.jobs.queue import deferral_app

PYTHON = sys.executable
TEST_PASSWORD = "correct-horse-battery-staple-42"


def pytest_configure() -> None:
    """Only the address of the database server comes from `.env`. Everything else there (a sandbox that is switched on,
    another port, limits) belongs to the installation and must not change what the tests see."""
    try:
        get_settings()  # cached
    except ValueError:
        return  # reported by the first test that needs the database
    Settings.model_config["env_file"] = None


def _dev_settings() -> Settings:
    try:
        return get_settings()
    except ValueError as exc:  # pragma: no cover - pydantic ValidationError: environment problem
        pytest.fail(f"SENTINEL_DATABASE_URL is not configured (.env missing?): {type(exc).__name__}")


def _with_db(libpq_url: str, dbname: str) -> str:
    params = {k: str(v) for k, v in conninfo_to_dict(libpq_url).items() if v is not None}
    params["dbname"] = dbname
    return make_conninfo("", **params)


def _to_url(conninfo: str) -> str:
    p = conninfo_to_dict(conninfo)
    host, port = p.get("host", "127.0.0.1"), p.get("port", 5432)
    return f"postgresql+psycopg://{p['user']}:{p['password']}@{host}:{port}/{p['dbname']}"


def drop_database(admin: str, name: str) -> None:
    """Autovacuum may be at work in the database. It belongs to the superuser, so FORCE is refused until it is done."""
    for attempt in range(30):
        try:
            with psycopg.connect(admin, autocommit=True) as conn:
                conn.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
            return
        except psycopg.errors.InsufficientPrivilege:
            if attempt == 29:
                raise
            time.sleep(1)


@pytest.fixture(scope="session")
def test_database() -> Iterator[str]:
    """Create and migrate a fresh database; yields its SQLAlchemy URL."""
    base = _dev_settings().libpq_url
    admin = _with_db(base, "postgres")
    name = f"sentinel_test_{uuid.uuid4().hex[:10]}"
    try:
        with psycopg.connect(admin, autocommit=True, connect_timeout=5) as conn:
            conn.execute(f'CREATE DATABASE "{name}"')
    except psycopg.OperationalError as exc:
        pytest.fail(
            f"PostgreSQL is not reachable - start it with scripts/dev/Start-DevDatabase.ps1 ({type(exc).__name__})"
        )
    url = _to_url(_with_db(base, name))
    config = Config(str(BACKEND_ROOT / "alembic.ini"))
    config.attributes["db_url"] = url
    try:
        command.upgrade(config, "head")
        yield url
    finally:
        drop_database(admin, name)


@pytest.fixture(scope="session")
def artifact_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("artifacts")


def offline_provider_catalog(directory: Path) -> Path:
    """The real catalog with every external RPC provider switched off, so ordinary tests never reach the network."""
    catalog = yaml.safe_load((REPO_ROOT / "config" / "providers.yaml").read_text(encoding="utf-8"))
    for provider in catalog["providers"]:
        if provider["adapter"] == "jsonrpc" and provider.get("base_url"):
            provider["enabled"] = False
    path = directory / "providers.offline.yaml"
    path.write_text(yaml.safe_dump(catalog, sort_keys=False), encoding="utf-8")
    return path


@pytest.fixture(autouse=True)
def no_external_network(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Second line of defence: a non-live test that opens a non-loopback socket fails instead of calling out."""
    if request.node.get_closest_marker("live"):
        return
    real_connect = socket.socket.connect

    def connect(self: socket.socket, address: Any) -> None:
        if isinstance(address, tuple) and address[0] not in ("127.0.0.1", "::1", "localhost"):
            raise AssertionError(f"test tried to reach the network: {address[0]}")
        real_connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", connect)


def make_settings(url: str, artifact_root: Path, **overrides: Any) -> Settings:
    if "providers_config_path" not in overrides:
        overrides["providers_config_path"] = offline_provider_catalog(artifact_root.parent)
    values: dict[str, Any] = {
        "database_url": url,
        "environment": "test",
        "artifact_root": artifact_root,
        "sandbox_runtime": "disabled",
        "usage_mode": "personal_non_commercial_research",
        "log_json": True,
        "rate_limit_per_minute": 10_000,
        "job_retry_base_seconds": 0.3,
        "job_retry_cap_seconds": 2.0,
        "job_stall_timeout_seconds": 5,
        "worker_heartbeat_seconds": 0.5,
        "worker_fetch_interval_seconds": 0.2,
        "cookie_secure": False,
        "allowed_hosts": ("testserver",),
    }
    values.update(overrides)
    return Settings(**values)


@pytest.fixture(scope="session")
def settings(test_database: str, artifact_root: Path) -> Settings:
    return make_settings(test_database, artifact_root)


@pytest.fixture(scope="session")
def factory(settings: Settings) -> Iterator[sessionmaker[Session]]:
    engine = make_engine(settings)
    yield make_session_factory(engine)
    engine.dispose()


@pytest.fixture(scope="session")
def app_client(settings: Settings) -> Iterator[TestClient]:
    app = create_app(settings, configure_logs=False)
    with TestClient(app) as client:  # runs the lifespan: registry sync
        yield client


@pytest.fixture
def client(app_client: TestClient) -> Iterator[TestClient]:
    app_client.cookies.clear()
    app_client.app.state.sentinel.limiter.reset()  # type: ignore[attr-defined]
    yield app_client
    app_client.cookies.clear()


@pytest.fixture(scope="session")
def queue_app(settings: Settings) -> Any:
    return deferral_app()


@pytest.fixture
def make_user(factory: sessionmaker[Session], settings: Settings) -> Callable[[str], str]:
    def _make(role: str) -> str:
        username = f"{role}_{uuid.uuid4().hex[:8]}"
        with transaction(factory) as session:
            AuthService(session, settings).create_user(
                username=username, display_name=username, role=role, password=TEST_PASSWORD, created_by=None
            )
        return username

    return _make


@dataclass
class LoggedIn:
    client: TestClient
    username: str
    csrf: str

    def post(self, url: str, **kwargs: Any) -> Any:
        headers = {"X-CSRF-Token": self.csrf, **kwargs.pop("headers", {})}
        return self.client.post(url, headers=headers, **kwargs)


@pytest.fixture
def login(client: TestClient, make_user: Callable[[str], str]) -> Callable[[str], LoggedIn]:
    def _login(role: str) -> LoggedIn:
        username = make_user(role)
        client.cookies.clear()
        response = client.post("/api/v1/auth/login", json={"username": username, "password": TEST_PASSWORD})
        assert response.status_code == 200, response.text
        return LoggedIn(client, username, response.json()["csrf_token"])

    return _login


# --- real worker subprocess -----------------------------------------------------------------------------------


def worker_env(settings: Settings) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("SENTINEL_")}
    env.update(
        {
            "SENTINEL_DATABASE_URL": settings.database_url.get_secret_value(),
            "SENTINEL_ENVIRONMENT": "test",
            "SENTINEL_ARTIFACT_ROOT": str(settings.artifact_root),
            "SENTINEL_SANDBOX_RUNTIME": "disabled",
            "SENTINEL_WORKER_QUEUES": '["core","ingest","ai","maintenance"]',
            "SENTINEL_PROVIDERS_CONFIG_PATH": str(settings.providers_config_path),
            "SENTINEL_JOB_RETRY_BASE_SECONDS": str(settings.job_retry_base_seconds),
            "SENTINEL_JOB_RETRY_CAP_SECONDS": str(settings.job_retry_cap_seconds),
            "SENTINEL_JOB_STALL_TIMEOUT_SECONDS": str(settings.job_stall_timeout_seconds),
            "SENTINEL_WORKER_HEARTBEAT_SECONDS": str(settings.worker_heartbeat_seconds),
            "SENTINEL_WORKER_FETCH_INTERVAL_SECONDS": str(settings.worker_fetch_interval_seconds),
            "PYTHONUNBUFFERED": "1",
        }
    )
    return env


@dataclass
class WorkerProcess:
    process: subprocess.Popen[bytes]
    log_path: Path

    def kill(self) -> None:
        """On Windows this is TerminateProcess: an immediate stop with no graceful shutdown (KL-034)."""
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=30)

    def log_text(self) -> str:
        return self.log_path.read_text(encoding="utf-8", errors="replace") if self.log_path.exists() else ""


@pytest.fixture
def start_worker(settings: Settings, tmp_path: Path) -> Iterator[Callable[[str], WorkerProcess]]:
    started: list[WorkerProcess] = []

    def _start(name: str = "test-worker") -> WorkerProcess:
        log_path = tmp_path / f"{name}-{len(started)}.log"
        handle = log_path.open("wb")
        process = subprocess.Popen(
            [PYTHON, "-m", "sentinel.worker", "--name", name],
            cwd=BACKEND_ROOT,
            env=worker_env(settings),
            stdout=handle,
            stderr=subprocess.STDOUT,
        )
        handle.close()
        worker = WorkerProcess(process, log_path)
        started.append(worker)
        return worker

    yield _start
    for worker in started:
        worker.kill()


def wait_for(predicate: Callable[[], Any], *, timeout: float = 30.0, interval: float = 0.2) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    raise AssertionError(f"condition not met within {timeout}s")
