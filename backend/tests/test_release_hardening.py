"""Encrypted credentials, limits in front of the routes, closing accounts, and a sweep that asks
every operation of the API without a session, without the CSRF token and with too few rights."""

from __future__ import annotations

import io
import json
import re
import sys
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from sentinel import __version__, cli
from sentinel.api import guards, reference
from sentinel.api.app import CLIENT_BUDGET_FACTOR, create_app
from sentinel.compliance import sbom
from sentinel.core.config import REPO_ROOT, Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.session import transaction
from sentinel.secrets import FileSecretProvider, protect

from . import test_findings_integration as findings
from .conftest import TEST_PASSWORD, LoggedIn, make_settings

ready = findings.ready
VALUE = "https://node.example.org/v2/SYNTHETIC-KEY-0123456789"
windows_only = pytest.mark.skipif(not protect.can_encrypt(), reason="uses the Windows Data Protection API")


# --- stored credentials ---------------------------------------------------------------------------------------------


@windows_only
def test_a_stored_credential_is_encrypted_for_this_account(tmp_path: Path) -> None:
    store = FileSecretProvider(tmp_path)
    store.put("rpc_url", VALUE)
    raw = (tmp_path / "rpc_url").read_bytes()
    assert raw.startswith(protect.PREFIX.encode()) and b"SYNTHETIC" not in raw and b"example" not in raw
    value = store.get("rpc_url")
    assert value is not None and value.get_secret_value() == VALUE
    assert store.protection("rpc_url") == "encrypted"
    store.put("rpc_url", VALUE)
    assert (tmp_path / "rpc_url").read_bytes() != raw  # equal values do not look equal


@windows_only
def test_a_moved_or_damaged_credential_gives_nothing(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    store = FileSecretProvider(tmp_path)
    store.put("rpc_one", VALUE)
    text_of_one = (tmp_path / "rpc_one").read_text(encoding="ascii")
    (tmp_path / "rpc_two").write_text(text_of_one, encoding="ascii")  # passed off as another reference
    (tmp_path / "rpc_three").write_text(text_of_one[:-12] + "AAAAAAAAAAAA", encoding="ascii")
    (tmp_path / "rpc_four").write_text(protect.PREFIX + "not base64!", encoding="ascii")
    for name in ("rpc_two", "rpc_three", "rpc_four"):
        assert store.get(name) is None and store.protection(name) == "unreadable"
    assert "cannot be decrypted" in caplog.text and "SYNTHETIC" not in caplog.text
    assert store.protection("rpc_missing") is None


@windows_only
def test_readable_files_still_work_and_can_be_encrypted(tmp_path: Path) -> None:
    (tmp_path / "rpc_url").write_text(VALUE + "\n", encoding="utf-8")
    store = FileSecretProvider(tmp_path)
    assert store.protection("rpc_url") == "plain"
    assert store.encrypt_stored() == ["rpc_url"] and store.encrypt_stored() == []
    assert store.protection("rpc_url") == "encrypted"
    value = store.get("rpc_url")
    assert value is not None and value.get_secret_value() == VALUE
    assert [p.name for p in tmp_path.iterdir()] == ["rpc_url"]


def test_nothing_is_written_where_it_cannot_be_encrypted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(protect, "IS_WINDOWS", False)
    with pytest.raises(SentinelError) as refused:
        FileSecretProvider(tmp_path).put("rpc_url", VALUE)
    assert refused.value.error_class == ErrorClass.NOT_CONFIGURED and "SYNTHETIC" not in str(refused.value)
    assert list(tmp_path.iterdir()) == []


# --- in front of the routes -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("header", "allowed"),
    [
        ("127.0.0.1:8000", True),
        ("localhost", True),
        ("[::1]:8000", True),
        ("LOCALHOST:5173", True),
        ("sentinel.example.org", True),
        ("attacker.example", False),
        ("127.0.0.1.attacker.example:8000", False),
        ("127.0.0.1@attacker.example", False),
        ("[::1", False),
        ("", False),
        (None, False),
    ],
)
def test_only_known_host_names_are_answered(header: str | None, allowed: bool) -> None:
    hosts = guards.allowed_hosts("127.0.0.1", ("sentinel.example.org",))
    assert guards.host_is_allowed(header, hosts) is allowed


@pytest.mark.integration
def test_a_foreign_host_name_gets_nothing(client: TestClient) -> None:
    for path in ("/healthz", "/api/v1/auth/me", "/"):
        response = client.get(path, headers={"Host": "attacker.example"})
        assert response.status_code == 421 and response.json()["title"] == "Wrong host name"


@pytest.mark.integration
def test_a_large_body_is_refused_before_it_is_read(client: TestClient) -> None:
    sent = 0

    def chunks() -> Iterator[bytes]:
        nonlocal sent
        for _ in range(8):
            sent += 1024 * 1024
            yield b" " * (1024 * 1024)

    body = b'{"username": "' + b"a" * guards.MAX_BODY_BYTES + b'"}'
    announced = client.post("/api/v1/auth/login", content=body, headers={"Content-Type": "application/json"})
    assert announced.status_code == 413 and "aaaa" not in announced.text
    unannounced = client.post("/api/v1/auth/login", content=chunks(), headers={"Content-Type": "application/json"})
    assert unannounced.status_code == 413 and sent >= 2 * 1024 * 1024
    unread = client.get("/healthz", headers={"Content-Length": str(guards.MAX_BODY_BYTES + 1)})
    assert unread.status_code == 413  # this route reads no body, so only the announced size can stop it
    bad = client.post("/api/v1/auth/login", content=b"{}", headers={"Content-Length": "-1"})
    assert bad.status_code == 413
    assert guards.body_limit(f"/api/v1/contracts/{uuid.uuid4()}/sources") == guards.MAX_SOURCE_BODY_BYTES
    assert guards.body_limit("/api/v1/contracts/x/sources/y") == guards.MAX_BODY_BYTES


@pytest.mark.integration
def test_changing_the_cookie_does_not_reset_the_request_limit(test_database: str, artifact_root: Path) -> None:
    settings = make_settings(test_database, artifact_root, rate_limit_per_minute=10)
    with TestClient(create_app(settings, configure_logs=False)) as client:
        codes = [
            client.get("/healthz", headers={"Cookie": f"sentinel_session={uuid.uuid4().hex}"}).status_code
            for _ in range(10 * CLIENT_BUDGET_FACTOR + 1)
        ]
    assert codes == [200] * (10 * CLIENT_BUDGET_FACTOR) + [429]


@pytest.mark.integration
def test_no_page_loads_scripts_of_other_sites(test_database: str, artifact_root: Path, tmp_path: Path) -> None:
    settings = make_settings(test_database, artifact_root, environment="development", frontend_dist=tmp_path)
    with TestClient(create_app(settings, configure_logs=False)) as client:
        assert client.get("/docs").status_code == 404 and client.get("/redoc").status_code == 404
        assert client.get("/openapi.json").status_code == 200
        assert "Strict-Transport-Security" not in client.get("/healthz").headers


@pytest.mark.integration
def test_production_settings(test_database: str, artifact_root: Path) -> None:
    with pytest.raises(ValueError, match="COOKIE_SECURE"):
        make_settings(test_database, artifact_root, environment="production")
    settings = make_settings(test_database, artifact_root, environment="production", cookie_secure=True)
    with TestClient(create_app(settings, configure_logs=False)) as client:
        assert client.get("/openapi.json").headers["content-type"] != "application/json"
        assert client.get("/healthz").headers["Strict-Transport-Security"].startswith("max-age=")


# --- accounts -------------------------------------------------------------------------------------------------------


@pytest.fixture
def run_cli(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> Callable[..., int]:
    monkeypatch.setattr(cli, "get_settings", lambda: settings)
    monkeypatch.setattr(cli, "configure_logging", lambda *_, **__: None)

    def run(*args: str, stdin: str = "") -> int:
        monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
        return cli.main(list(args))

    return run


@pytest.mark.integration
def test_a_closed_account_loses_its_sessions_at_once(
    login: Callable[[str], LoggedIn], run_cli: Callable[..., int], factory: sessionmaker[Session]
) -> None:
    user = login("lead")
    credentials = {"username": user.username, "password": TEST_PASSWORD}
    assert user.client.get("/api/v1/auth/me").status_code == 200
    assert run_cli("disable-user", "--username", user.username) == 0
    assert user.client.get("/api/v1/auth/me").status_code == 401
    assert user.client.post("/api/v1/auth/login", json=credentials).status_code == 401
    assert run_cli("enable-user", "--username", user.username) == 0
    assert user.client.get("/api/v1/auth/me").status_code == 401  # the old session stays ended
    assert user.client.post("/api/v1/auth/login", json=credentials).status_code == 200
    with transaction(factory) as session:
        actions = session.execute(
            text("SELECT action FROM audit_event WHERE details->>'username' = :name ORDER BY id"),
            {"name": user.username},
        ).scalars()
        assert list(actions)[-2:] == ["user.disabled", "user.enabled"]
    assert run_cli("disable-user", "--username", "nobody") == 1


@pytest.mark.integration
def test_a_new_password_ends_the_sessions(
    login: Callable[[str], LoggedIn], run_cli: Callable[..., int], capsys: pytest.CaptureFixture[str]
) -> None:
    user, new = login("analyst"), "another-long-passphrase-42"
    command = ("set-password", "--username", user.username, "--password-stdin")
    assert run_cli(*command, stdin="short\n") == 1
    assert user.client.get("/api/v1/auth/me").status_code == 200  # nothing happened
    capsys.readouterr()
    assert run_cli(*command, stdin=new + "\n") == 0
    assert capsys.readouterr().out == "password set; all sessions of this user have ended\n"
    assert user.client.get("/api/v1/auth/me").status_code == 401
    for password, status in ((TEST_PASSWORD, 401), (new, 200)):
        body = {"username": user.username, "password": password}
        assert user.client.post("/api/v1/auth/login", json=body).status_code == status


# --- every operation ------------------------------------------------------------------------------------------------

PUBLIC = {("get", "/healthz"), ("get", "/readyz"), ("post", "/api/v1/auth/login")}
FOR_VIEWERS = {("post", "/api/v1/auth/logout")}


def operations(client: TestClient) -> list[tuple[str, str]]:
    found = client.app.openapi()["paths"]  # type: ignore[attr-defined]
    return sorted((method, path) for path, methods in found.items() for method in methods)


def call(client: TestClient, method: str, path: str, **kwargs: Any) -> Any:
    names = {"chain_id": "1", "address": "0x" + "11" * 20, "component_id": "lib:none", "provider_id": "none"}
    names |= {"slug": "none", "engine": "slither"}
    url = re.sub(r"\{(\w+)\}", lambda m: names.get(m[1], str(uuid.uuid4())), path)
    return client.request(method, url, json=None if method == "get" else {}, **kwargs)


@pytest.mark.integration
def test_every_operation_needs_a_session(client: TestClient) -> None:
    found = [op for op in operations(client) if op not in PUBLIC]
    assert len(found) > 90
    assert {(m, p): call(client, m, p).status_code for m, p in found} == dict.fromkeys(found, 401)


@pytest.mark.integration
def test_every_change_needs_the_csrf_token(login: Callable[[str], LoggedIn]) -> None:
    admin = login("admin")
    found = [(m, p) for m, p in operations(admin.client) if m != "get" and (m, p) not in PUBLIC]
    assert len(found) > 45
    assert {(m, p): call(admin.client, m, p).status_code for m, p in found} == dict.fromkeys(found, 403)


@pytest.mark.integration
def test_a_viewer_can_change_nothing(ready: sessionmaker[Session], login: Callable[[str], LoggedIn]) -> None:
    viewer = login("viewer")
    changes = [(m, p) for m, p in operations(viewer.client) if m != "get" and (m, p) not in PUBLIC | FOR_VIEWERS]
    headers = {"X-CSRF-Token": viewer.csrf}
    assert {(m, p): call(viewer.client, m, p, headers=headers).status_code for m, p in changes} == dict.fromkeys(
        changes, 403
    )


# --- what the release says about itself -----------------------------------------------------------------------------


def test_the_bill_of_materials_is_current_and_complete() -> None:
    assert sbom.main(["--check"]) == 0, "run python -m sentinel.compliance.sbom"
    components = json.loads(sbom.TARGET.read_text(encoding="utf-8"))["components"]
    assert len(components) > 300 and all(c.get("licenses") for c in components)
    shipped = {c["name"] for c in components if c["scope"] == "required" and c["purl"].startswith("pkg:npm/")}
    assert len(shipped) == 10 and {"react", "react-dom", "react-router"} <= shipped
    assert "playwright-core" not in shipped


def test_the_endpoint_table_is_current_and_every_route_is_guarded(settings: Settings) -> None:
    text_now = reference.DOCUMENT.read_text(encoding="utf-8")
    assert reference.render(settings, text_now) == text_now, "run python -m sentinel.api.reference"
    open_routes = {(method.lower(), path) for path, method, needs, _ in reference.routes(settings) if needs == "none"}
    assert open_routes == PUBLIC


def test_one_version_number() -> None:
    package = json.loads((REPO_ROOT / "frontend" / "package.json").read_text(encoding="utf-8"))
    contract = json.loads((REPO_ROOT / "frontend" / "openapi" / "openapi.json").read_text(encoding="utf-8"))
    assert {__version__, package["version"], contract["info"]["version"]} == {"0.11.0"}
