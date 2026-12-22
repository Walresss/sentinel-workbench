"""One double-click (``Sentinel.cmd``): the script updates an older database after a backup, starts API and worker, and
ends both again. It runs here against a throw-away database; the browser is not opened."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import threading
import time
import urllib.request
import uuid
from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy.engine import make_url

from sentinel.cli import _start_check
from sentinel.core.config import BACKEND_ROOT, REPO_ROOT, Settings
from sentinel.core.platform import IS_WINDOWS

from .conftest import drop_database, make_settings

pytestmark = [pytest.mark.integration, pytest.mark.skipif(not IS_WINDOWS, reason="a script for Windows PowerShell")]
BEFORE_THE_NEWEST = "0011"


@pytest.fixture
def older(settings: Settings, tmp_path: Path) -> Iterator[Settings]:
    """A database of the version before, with one account."""
    server = settings.libpq_url.rsplit("/", 1)[0]
    name = f"sentinel_test_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(f"{server}/postgres", autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{name}"')
    try:
        url = f"{settings.sqlalchemy_url.rsplit('/', 1)[0]}/{name}"
        yield make_settings(url, tmp_path / "artifacts")
    finally:
        drop_database(f"{server}/postgres", name)


def migrate(settings: Settings, revision: str) -> None:
    config = Config(str(BACKEND_ROOT / "alembic.ini"))
    config.attributes["db_url"] = settings.sqlalchemy_url
    command.upgrade(config, revision)


def test_the_check_tells_the_states_of_a_database_apart(older: Settings) -> None:
    assert _start_check(older) == {"database": "empty", "users": 0}
    migrate(older, BEFORE_THE_NEWEST)
    assert _start_check(older) == {"database": "behind", "users": 0}
    migrate(older, "head")
    assert _start_check(older)["database"] == "current"
    with psycopg.connect(older.libpq_url, autocommit=True) as conn:
        conn.execute("UPDATE alembic_version SET version_num = '9999'")
    assert _start_check(older)["database"] == "unknown"


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def answers(address: str) -> bool:
    try:
        with urllib.request.urlopen(f"{address}/healthz", timeout=2) as response:  # noqa: S310 - own address
            return bool(json.load(response)["status"] == "ok")
    except OSError:
        return False


def test_one_start_updates_runs_and_ends_everything(older: Settings, tmp_path: Path) -> None:
    migrate(older, BEFORE_THE_NEWEST)
    with psycopg.connect(older.libpq_url, autocommit=True) as conn:
        conn.execute(
            "INSERT INTO app_user (id, username, display_name, password_hash, role) VALUES (%s, %s, 'A', 'x', 'admin')",
            (uuid.uuid4(), "analyst"),
        )
    address = f"http://127.0.0.1:{(port := free_port())}"
    url = make_url(older.sqlalchemy_url).render_as_string(hide_password=False)
    environment = os.environ | {
        "SENTINEL_DATABASE_URL": url,
        "SENTINEL_ARTIFACT_ROOT": str(tmp_path / "artifacts"),
        "SENTINEL_SECRETS_DIR": str(tmp_path / "secrets"),
        "SENTINEL_API_PORT": str(port),
        "SENTINEL_WORKER_NAME": "start-script",
    }
    (tmp_path / "artifacts").mkdir(exist_ok=True)
    logs, backups = tmp_path / "logs", tmp_path / "backups"
    process = subprocess.Popen(
        ["cmd", "/c", str(REPO_ROOT / "Sentinel.cmd"), "-NoBrowser", "-NoBuild", "-LogDir", str(logs),
         "-BackupDir", str(backups)],
        env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )  # fmt: skip
    printed: list[bytes] = []
    assert process.stdout is not None and process.stdin is not None
    reader = threading.Thread(target=lambda out=process.stdout: printed.extend(out), daemon=True)
    reader.start()
    try:
        deadline = time.monotonic() + 90
        while not any(b"4/4" in line for line in printed):
            assert process.poll() is None and time.monotonic() < deadline, b"".join(printed).decode("cp857", "replace")
            time.sleep(0.2)
        assert answers(address)
        assert _start_check(older) == {"database": "current", "users": 1}
        (backup,) = backups.iterdir()
        assert (backup / "database.dump").stat().st_size > 10_000
        while True:
            with psycopg.connect(older.libpq_url) as conn:
                row = conn.execute("SELECT count(*) FROM procrastinate_workers").fetchone()
            if row == (1,):
                break
            assert time.monotonic() < deadline, "no worker"
            time.sleep(0.2)
        process.stdin.write(b"\r\n")
        process.stdin.flush()
        assert process.wait(30) == 0
    finally:
        if process.poll() is None:
            subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"], capture_output=True, check=False)
    reader.join(5)
    text = b"".join(printed).decode("cp857", "replace")
    assert not answers(address)
    password = make_url(url).password
    assert password and password not in text
    assert not any(password in file.read_text("utf-8", "replace") for file in logs.iterdir())
    with psycopg.connect(older.libpq_url) as conn:
        others = conn.execute("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()").fetchone()
    assert others == (1,)  # only this question: API and worker are gone
