"""What the user interface needs: counts, names, search, programme state, provider credentials and the
delivery of the built interface (ADR-043)."""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from sentinel.api.app import create_app
from sentinel.api.frontend import CONTENT_SECURITY_POLICY
from sentinel.api.openapi import CONTRACT, render
from sentinel.core.config import Settings
from sentinel.db.session import transaction
from sentinel.secrets import FileSecretProvider
from sentinel.secrets.protect import is_encrypted

from . import test_findings_integration as findings
from .conftest import TEST_PASSWORD, LoggedIn, make_settings
from .test_unit_programs_reports import asset, policy

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("ready")]
ready = findings.ready  # chains and providers are in the database
SECRET_URL = "https://node.example.org/v2/SYNTHETIC-KEY-0123456789"
LICENSED, SELF_HOSTED = "rpc_ethereum_licensed", "rpc_ethereum_selfhosted"
MakeUser = Callable[[str], str]


@pytest.fixture
def folders(tmp_path: Path) -> dict[str, Path]:
    made = {name: tmp_path / name for name in ("secrets", "programs", "dist")}
    for folder in made.values():
        folder.mkdir()
    (made["dist"] / "assets").mkdir()
    (made["dist"] / "index.html").write_text("<!doctype html><title>Sentinel</title>", encoding="utf-8")
    (made["dist"] / "assets" / "app.js").write_text("export {}", encoding="utf-8")
    (made["dist"] / "notes.txt").write_text("not for anybody", encoding="utf-8")
    return made


@pytest.fixture
def own_app(test_database: str, artifact_root: Path, folders: dict[str, Path]) -> Iterator[TestClient]:
    settings = make_settings(
        test_database,
        artifact_root,
        secrets_dir=folders["secrets"],
        programs_dir=folders["programs"],
        frontend_dist=folders["dist"],
    )
    with TestClient(create_app(settings, configure_logs=False)) as client:
        yield client


def sign_in(client: TestClient, username: str) -> LoggedIn:
    client.cookies.clear()
    response = client.post("/api/v1/auth/login", json={"username": username, "password": TEST_PASSWORD})
    assert response.status_code == 200, response.text
    return LoggedIn(client, username, response.json()["csrf_token"])


def settings_of(client: TestClient, provider_id: str) -> dict[str, Any]:
    rows = {row["provider_id"]: row for row in client.get("/api/v1/providers/settings").json()}
    return dict(rows[provider_id])


def put_secret(user: LoggedIn, provider_id: str, value: str) -> Any:
    url = f"/api/v1/providers/{provider_id}/secret"
    return user.client.put(url, json={"value": value}, headers={"X-CSRF-Token": user.csrf})


# --- overview ---------------------------------------------------------------------------------------------------------


def test_overview_counts_stored_rows(login: Callable[[str], LoggedIn], factory: sessionmaker[Session]) -> None:
    user = login("analyst")
    before = user.client.get("/api/v1/overview").json()
    assert user.post("/api/v1/jobs/demo", json={"message": "counted"}).status_code < 300
    after = user.client.get("/api/v1/overview").json()
    with transaction(factory) as session:
        states = {k: int(v) for k, v in session.execute(text("SELECT state, count(*) FROM job GROUP BY state")).all()}
        totals = {
            name: session.execute(text(f"SELECT count(*) FROM {table}")).scalar_one()  # noqa: S608 - fixed names
            for name, table in {
                "chains": "chain",
                "protocols": "protocol",
                "contracts": "contract",
                "source_snapshots": "source_snapshot",
                "findings": "finding",
                "programs": "bounty_program",
                "reports": "report_draft",
            }.items()
        }
    assert after["jobs_by_state"] == states
    assert sum(after["jobs_by_state"].values()) == sum(before["jobs_by_state"].values()) + 1
    assert {k: after["totals"][k] for k in totals} == totals
    assert sum(after["contracts_by_source"].values()) == totals["contracts"]
    assert sum(after["findings_by_status"].values()) == totals["findings"]


def test_overview_reports_no_worker_when_none_runs(
    login: Callable[[str], LoggedIn], factory: sessionmaker[Session]
) -> None:
    with transaction(factory) as session:
        session.execute(text("UPDATE procrastinate_workers SET last_heartbeat = now() - interval '1 hour'"))
    assert login("viewer").client.get("/api/v1/overview").json()["workers"] == 0


@pytest.mark.parametrize(
    "path", ["overview", "people", "program-catalog", "programs", "tool-runs", "providers/settings", "protocols"]
)
def test_reading_needs_a_session(client: TestClient, path: str) -> None:
    assert client.get(f"/api/v1/{path}").status_code == 401


def test_people_shows_names_and_roles_only(login: Callable[[str], LoggedIn]) -> None:
    rows = login("viewer").client.get("/api/v1/people").json()
    assert rows and all(set(row) == {"id", "display_name", "role"} for row in rows)


# --- search -----------------------------------------------------------------------------------------------------------


def test_protocol_search_is_literal_and_filters_by_chain(
    login: Callable[[str], LoggedIn], factory: sessionmaker[Session]
) -> None:
    mark = uuid.uuid4().hex[:10]
    with transaction(factory) as session:
        for name in (f"Alpha_{mark}", f"AlphaX{mark}"):
            session.execute(
                text("INSERT INTO protocol (id, canonical_slug, name) VALUES (:i, :s, :n)"),
                {"i": uuid.uuid4(), "s": name.lower().replace("_", "-"), "n": name},
            )
    client = login("viewer").client

    def names(**params: Any) -> list[str]:
        return [p["name"] for p in client.get("/api/v1/protocols", params=params).json()["items"]]

    assert sorted(names(q=mark.upper())) == sorted([f"Alpha_{mark}", f"AlphaX{mark}"])
    assert names(q=f"alpha_{mark}") == [f"Alpha_{mark}"]  # "_" is a character, not a pattern
    assert names(q=mark, chain_id=1) == []
    assert client.get("/api/v1/protocols", params={"q": "a\x00b"}).status_code == 422


def test_contract_search_by_address_start(login: Callable[[str], LoggedIn]) -> None:
    user = login("analyst")
    address = "0x" + uuid.uuid4().hex + "00c0ffee"
    made = user.post("/api/v1/contracts", json={"chain_id": 1, "address": address})
    assert made.status_code in (200, 201), made.text
    for start in (address[:14], address[2:14].upper(), address):
        rows = user.client.get("/api/v1/contracts", params={"address": start}).json()["items"]
        assert [r["address"].lower() for r in rows] == [address]
    assert user.client.get("/api/v1/contracts", params={"address": "0x%"}).status_code == 422


# --- programme state and catalogue ------------------------------------------------------------------------------------


def write_catalogue(folder: Path, slug: str, **changes: Any) -> None:
    program = {"slug": slug, "name": "Synthetic", "operator": "Synthetic Labs", "platform": "self_hosted"}
    body = {"schema_version": 1, "program": program, "policy": policy(**changes)}
    (folder / f"{slug}.yaml").write_text(yaml.safe_dump(json.loads(json.dumps(body, default=str))), encoding="utf-8")


def test_catalogue_import_stays_pending_and_the_importer_cannot_approve(
    own_app: TestClient, folders: dict[str, Path], make_user: MakeUser
) -> None:
    slug = f"synthetic-{uuid.uuid4().hex[:8]}"
    write_catalogue(folders["programs"], slug, assets=[asset(), asset(address="0x" + "22" * 20, in_scope=False)])
    viewer = sign_in(own_app, make_user("viewer"))
    (entry,) = viewer.client.get("/api/v1/program-catalog").json()
    assert (entry["slug"], entry["program_id"], entry["stored_status"]) == (slug, None, None)
    assert (entry["eligible_assets"], entry["excluded_assets"], entry["importable"]) == (1, 1, True)
    assert viewer.post(f"/api/v1/program-catalog/{slug}/imports").status_code == 403

    lead = sign_in(own_app, make_user("lead"))
    assert lead.post("/api/v1/program-catalog/unlisted/imports").status_code == 404
    made = lead.post(f"/api/v1/program-catalog/{slug}/imports")
    assert made.status_code == 201, made.text
    again = lead.post(f"/api/v1/program-catalog/{slug}/imports")
    assert again.status_code == 200 and len(again.json()["policies"]) == 1
    recorded = made.json()["policies"][0]
    version = recorded["policy"]
    assert (version["status"], version["origin"], recorded["stale_reason"]) == ("pending", "catalog", None)
    decision = {"decision": "approved", "reason": "I imported it myself"}
    assert lead.post(f"/api/v1/program-policies/{version['id']}/decision", json=decision).status_code == 403

    row = next(p for p in lead.client.get("/api/v1/programs").json() if p["slug"] == slug)
    assert (row["attention"], row["version_status"]) == (["PENDING_REVIEW"], "pending")
    (entry,) = lead.client.get("/api/v1/program-catalog").json()
    assert (entry["stored_version"], entry["stored_status"]) == (1, "pending")


def test_an_old_catalogue_file_is_shown_as_not_importable(
    own_app: TestClient, folders: dict[str, Path], make_user: MakeUser
) -> None:
    slug = f"old-{uuid.uuid4().hex[:8]}"
    now = datetime.now(UTC)
    write_catalogue(
        folders["programs"],
        slug,
        checked_at=(now - timedelta(days=8)).isoformat(),
        valid_until=(now + timedelta(days=20)).isoformat(),
    )
    lead = sign_in(own_app, make_user("lead"))
    assert lead.client.get("/api/v1/program-catalog").json()[0]["importable"] is False
    assert lead.post(f"/api/v1/program-catalog/{slug}/imports").status_code == 422


def test_an_approved_version_goes_stale_without_a_check(
    own_app: TestClient, folders: dict[str, Path], make_user: MakeUser, factory: sessionmaker[Session]
) -> None:
    slug = f"synthetic-{uuid.uuid4().hex[:8]}"
    write_catalogue(folders["programs"], slug)
    made = sign_in(own_app, make_user("analyst")).post(f"/api/v1/program-catalog/{slug}/imports").json()
    lead = sign_in(own_app, make_user("lead"))
    version = made["policies"][0]["policy"]["id"]
    body = {"decision": "approved", "reason": "compared with the official page"}
    assert lead.post(f"/api/v1/program-policies/{version}/decision", json=body).status_code == 200

    def row() -> dict[str, Any]:
        return next(p for p in lead.client.get("/api/v1/programs").json() if p["slug"] == slug)

    assert row()["attention"] == ["CURRENT"] and row()["stale_reason"] is None
    check = {"outcome": "changed", "checked_at": datetime.now(UTC).isoformat(), "note": "the page differs"}
    assert lead.post(f"/api/v1/program-policies/{version}/checks", json=check).status_code == 201
    assert row()["attention"] == ["STALE"] and row()["stale_reason"]
    counts = lead.client.get("/api/v1/overview").json()["programs_by_attention"]
    assert counts["STALE"] >= 1


# --- provider credentials ---------------------------------------------------------------------------------------------


def test_only_an_admin_sees_and_saves_provider_settings(own_app: TestClient, make_user: MakeUser) -> None:
    for role in ("viewer", "analyst", "lead"):
        user = sign_in(own_app, make_user(role))
        assert user.client.get("/api/v1/providers/settings").status_code == 403
        assert put_secret(user, SELF_HOSTED, SECRET_URL).status_code == 403


def test_a_saved_credential_never_comes_back(
    own_app: TestClient,
    folders: dict[str, Path],
    make_user: MakeUser,
    factory: sessionmaker[Session],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    admin = sign_in(own_app, make_user("admin"))
    assert settings_of(admin.client, SELF_HOSTED)["secret_source"] is None
    saved = put_secret(admin, SELF_HOSTED, SECRET_URL)
    assert saved.status_code == 200, saved.text
    stored = (folders["secrets"] / "rpc_ethereum_selfhosted_url").read_bytes()
    assert is_encrypted(stored.decode("ascii")) and b"SYNTHETIC" not in stored
    reread = FileSecretProvider(folders["secrets"]).get("rpc_ethereum_selfhosted_url")
    assert reread is not None and reread.get_secret_value() == SECRET_URL
    assert [p.name for p in folders["secrets"].iterdir()] == ["rpc_ethereum_selfhosted_url"]  # no draft is left
    shown = settings_of(admin.client, SELF_HOSTED)
    assert (shown["secret_source"], shown["can_save_secret"]) == ("file", True)
    assert shown["secret_protection"] == "encrypted" and "Encrypted by Windows" in shown["secret_note"]
    seen = [saved.text, caplog.text]
    for path in ("providers/settings", "providers", "audit-events?limit=200", "system/secrets", "overview"):
        seen.append(admin.client.get(f"/api/v1/{path}").text)
    assert not any("SYNTHETIC-KEY" in body or "node.example.org" in body for body in seen)
    with transaction(factory) as session:
        details = session.execute(
            text("SELECT details FROM audit_event WHERE action = 'provider.secret_saved' ORDER BY id DESC LIMIT 1")
        ).scalar_one()
    assert details == {"reference": "rpc_ethereum_selfhosted_url"}

    headers = {"X-CSRF-Token": admin.csrf}
    url = f"/api/v1/providers/{SELF_HOSTED}/secret"
    assert admin.client.delete(url, headers=headers).json()["secret_source"] is None
    assert list(folders["secrets"].iterdir()) == []
    assert admin.client.delete(url, headers=headers).status_code == 404


def test_saving_a_credential_needs_the_csrf_token(own_app: TestClient, make_user: MakeUser) -> None:
    admin = sign_in(own_app, make_user("admin"))
    response = admin.client.put(f"/api/v1/providers/{SELF_HOSTED}/secret", json={"value": SECRET_URL})
    assert response.status_code == 403


@pytest.mark.parametrize(
    "value",
    [
        "http://node.example.org/KEYKEY",
        "ftp://node.example.org/KEYKEY",
        "KEYKEY",
        "https://KEYKEY space.example.org",
        "https://[KEYKEY",
        "https://node.example.org:KEYKEY/",
        "https://node.example.org/KEYKEY\r\nX: 1",
        "https://node.example.org/" + "KEYKEY" * 400,
        "   ",
    ],
)
def test_a_bad_endpoint_is_refused_without_repeating_it(
    own_app: TestClient, folders: dict[str, Path], make_user: MakeUser, value: str
) -> None:
    response = put_secret(sign_in(own_app, make_user("admin")), SELF_HOSTED, value)
    assert response.status_code == 422
    assert "KEYKEY" not in response.text
    assert list(folders["secrets"].iterdir()) == []


def test_http_is_accepted_for_this_machine_only(own_app: TestClient, make_user: MakeUser) -> None:
    admin = sign_in(own_app, make_user("admin"))
    assert put_secret(admin, SELF_HOSTED, "http://127.0.0.1:8545").status_code == 200
    assert put_secret(admin, SELF_HOSTED, "http://127.0.0.1.example.org:8545").status_code == 422


def test_a_blocked_provider_gets_no_credential(
    own_app: TestClient, folders: dict[str, Path], make_user: MakeUser
) -> None:
    admin = sign_in(own_app, make_user("admin"))
    row = settings_of(admin.client, LICENSED)
    assert row["status"].startswith("BLOCKED") and row["can_save_secret"] is False
    response = put_secret(admin, LICENSED, SECRET_URL)
    assert response.status_code == 409 and "licence policy" in response.json()["detail"]
    assert list(folders["secrets"].iterdir()) == []
    assert put_secret(admin, "nobody", SECRET_URL).status_code == 404


def test_an_environment_variable_wins_and_is_not_replaced(
    own_app: TestClient, folders: dict[str, Path], make_user: MakeUser, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SENTINEL_SECRET__RPC_ETHEREUM_SELFHOSTED_URL", SECRET_URL)
    admin = sign_in(own_app, make_user("admin"))
    row = settings_of(admin.client, SELF_HOSTED)
    assert (row["secret_source"], row["can_save_secret"]) == ("env", False)
    assert put_secret(admin, SELF_HOSTED, SECRET_URL).status_code == 409


def test_without_a_secrets_directory_nothing_can_be_saved(login: Callable[[str], LoggedIn]) -> None:
    admin = login("admin")
    row = settings_of(admin.client, SELF_HOSTED)
    assert row["can_save_secret"] is False and "SENTINEL_SECRETS_DIR" in row["secret_note"]
    assert put_secret(admin, SELF_HOSTED, SECRET_URL).status_code == 409


# --- the built interface ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/", "/login", "/contracts/anything", "/reports"])
def test_every_page_is_the_same_document_with_a_strict_policy(own_app: TestClient, path: str) -> None:
    response = own_app.get(path)
    assert response.status_code == 200 and "<title>Sentinel</title>" in response.text
    csp = response.headers["Content-Security-Policy"]
    assert csp == CONTENT_SECURITY_POLICY
    assert "unsafe" not in csp and "http" not in csp and "*" not in csp
    for directive in ("default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "base-uri 'none'"):
        assert directive in csp.split("; ")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"


def test_the_interface_hides_nothing_of_the_api_and_no_other_file(own_app: TestClient) -> None:
    assert own_app.get("/assets/app.js").status_code == 200
    assert own_app.get("/assets/missing.js").status_code == 404
    unknown = own_app.get("/api/v1/unknown")
    assert unknown.status_code == 404 and unknown.json()["error_class"] == "NOT_FOUND"
    assert own_app.get("/api/v1/jobs").status_code == 401
    assert "not for anybody" not in own_app.get("/notes.txt").text
    for attempt in ("/assets/../notes.txt", "/assets/%2e%2e/notes.txt", "/assets/..%5Cnotes.txt"):
        assert "not for anybody" not in own_app.get(attempt).text


def test_without_a_build_the_api_serves_no_page(test_database: str, artifact_root: Path, tmp_path: Path) -> None:
    settings = make_settings(test_database, artifact_root, frontend_dist=tmp_path / "missing")
    with TestClient(create_app(settings, configure_logs=False)) as client:
        assert client.get("/").status_code == 404
        assert client.get("/healthz").status_code == 200


def test_the_committed_contract_matches_the_code(settings: Settings) -> None:
    assert CONTRACT.read_text(encoding="utf-8") == render(settings), "run: python -m sentinel.api.openapi"
