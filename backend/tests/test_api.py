"""HTTP API: health/readiness, auth + CSRF + lockout, permission matrix, problem responses, rate limiting."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from sentinel.api.app import create_app
from sentinel.core.config import Settings

from .conftest import TEST_PASSWORD, LoggedIn, make_settings

pytestmark = pytest.mark.integration


def test_healthz(client: TestClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"


def test_readyz_reports_real_dependencies(client: TestClient, login: Callable[[str], LoggedIn]) -> None:
    anonymous = client.get("/readyz")
    assert anonymous.status_code == 200, anonymous.text
    body = anonymous.json()
    assert body["status"] == "ready"
    for name in ("database", "migrations", "queue_schema", "compliance_registry", "artifact_store"):
        assert body["checks"][name] == "ok"
    assert body["checks"]["isolated_execution"] == "unavailable"
    assert "details" not in body  # no internals for anonymous callers

    login("admin")
    details = client.get("/readyz").json()["details"]
    assert details["database"]["detail"].startswith("PostgreSQL 18")
    assert "ADR-034" in details["isolated_execution"]["detail"] or "disabled" in details["isolated_execution"]["detail"]

    login("viewer")
    assert "details" not in client.get("/readyz").json()


def test_readyz_fails_when_database_is_unreachable(tmp_path: Path) -> None:
    settings = make_settings("postgresql+psycopg://nobody:nothing@127.0.0.1:1/none", tmp_path)
    with TestClient(create_app(settings, configure_logs=False)) as unreachable:
        response = unreachable.get("/readyz")
    assert response.status_code == 503
    assert response.json()["checks"]["database"] == "fail"
    assert "nothing" not in response.text


def test_request_id_is_echoed_or_generated(client: TestClient) -> None:
    assert (
        client.get("/healthz", headers={"X-Request-ID": "client-req-0001"}).headers["X-Request-ID"] == "client-req-0001"
    )
    generated = client.get("/healthz", headers={"X-Request-ID": "bad id with spaces"}).headers["X-Request-ID"]
    assert generated != "bad id with spaces" and len(generated) == 32


def test_login_sets_secure_cookie_attributes(client: TestClient, make_user: Callable[[str], str]) -> None:
    username = make_user("viewer")
    response = client.post("/api/v1/auth/login", json={"username": username, "password": TEST_PASSWORD})
    assert response.status_code == 200
    cookies = response.headers.get_list("set-cookie")
    session_cookie = next(c for c in cookies if c.startswith("sentinel_session="))
    assert "HttpOnly" in session_cookie and "SameSite=strict" in session_cookie and "Path=/" in session_cookie
    csrf_cookie = next(c for c in cookies if c.startswith("sentinel_csrf="))
    assert "HttpOnly" not in csrf_cookie
    me = client.get("/api/v1/auth/me").json()
    assert me["user"]["username"] == username and me["permissions"] == ["compliance.read", "read"]


def test_bad_login_is_generic_and_locks_out(client: TestClient, make_user: Callable[[str], str]) -> None:
    username = make_user("analyst")
    unknown = client.post("/api/v1/auth/login", json={"username": "no_such_user", "password": "whatever-123"})
    wrong = client.post("/api/v1/auth/login", json={"username": username, "password": "wrong-password-1"})
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json()["detail"] == wrong.json()["detail"]
    assert wrong.headers["content-type"] == "application/problem+json"
    for _ in range(4):  # 5 failures in total -> locked (default SENTINEL_LOGIN_MAX_FAILURES=5)
        client.post("/api/v1/auth/login", json={"username": username, "password": "wrong-password-1"})
    locked = client.post("/api/v1/auth/login", json={"username": username, "password": TEST_PASSWORD})
    assert locked.status_code == 401


def test_validation_errors_do_not_echo_secrets(client: TestClient) -> None:
    response = client.post("/api/v1/auth/login", json={"username": "x", "password": "Sup3r-Secret-Pw!", "extra": 1})
    assert response.status_code == 422
    assert "Sup3r-Secret-Pw!" not in response.text
    assert response.json()["error_class"] == "INVALID_INPUT"


def test_authentication_required(client: TestClient) -> None:
    for path in ("/api/v1/auth/me", "/api/v1/jobs", "/api/v1/compliance/components", "/api/v1/system/execution"):
        response = client.get(path)
        assert response.status_code == 401, path
        assert response.json()["error_class"] == "AUTH_FAILED"


def test_csrf_is_required_for_mutations(login: Callable[[str], LoggedIn]) -> None:
    user = login("analyst")
    body = {"message": "hello"}
    missing = user.client.post("/api/v1/jobs/demo", json=body)
    wrong = user.client.post("/api/v1/jobs/demo", json=body, headers={"X-CSRF-Token": "not-the-token"})
    assert missing.status_code == wrong.status_code == 403
    assert user.post("/api/v1/jobs/demo", json=body).status_code == 201


def test_logout_revokes_the_session(login: Callable[[str], LoggedIn]) -> None:
    user = login("viewer")
    session_token = user.client.cookies.get("sentinel_session")
    assert user.post("/api/v1/auth/logout").status_code == 204
    user.client.cookies.set("sentinel_session", session_token or "")
    assert user.client.get("/api/v1/auth/me").status_code == 401


@pytest.mark.parametrize(
    ("role", "expected"),
    [
        ("viewer", {"jobs": 200, "demo": 403, "audit": 403, "users": 403, "review": 403}),
        ("analyst", {"jobs": 200, "demo": 201, "audit": 403, "users": 403, "review": 403}),
        ("lead", {"jobs": 200, "demo": 201, "audit": 200, "users": 403, "review": 403}),
        ("admin", {"jobs": 200, "demo": 201, "audit": 200, "users": 200, "review": 201}),
    ],
)
def test_permission_matrix(login: Callable[[str], LoggedIn], role: str, expected: dict[str, int]) -> None:
    user = login(role)
    c = user.client
    review = {"review_type": "legal_review", "reference": "MEMO-TEST-1", "valid_from": "2026-12-01"}
    got = {
        "jobs": c.get("/api/v1/jobs").status_code,
        "demo": user.post("/api/v1/jobs/demo", json={"message": "perm"}).status_code,
        "audit": c.get("/api/v1/audit-events").status_code,
        "users": c.get("/api/v1/admin/users").status_code,
        "review": user.post("/api/v1/compliance/components/api:blockscout-universal/reviews", json=review).status_code,
    }
    assert got == expected


def test_admin_creates_users_with_password_policy(login: Callable[[str], LoggedIn]) -> None:
    admin = login("admin")
    weak = admin.post("/api/v1/admin/users", json={"username": "weakling", "display_name": "W", "role": "viewer",
                                                   "password": "short"})  # fmt: skip
    assert weak.status_code == 422
    ok = admin.post("/api/v1/admin/users", json={"username": f"new_{admin.username[-8:]}", "display_name": "N",
                                                 "role": "viewer", "password": "a-strong-enough-pass"})  # fmt: skip
    assert ok.status_code == 201 and ok.json()["role"] == "viewer"
    assert "password" not in ok.text


def test_prohibited_components_cannot_be_unlocked(login: Callable[[str], LoggedIn]) -> None:
    admin = login("admin")
    review = {"review_type": "legal_review", "reference": "MEMO-1", "valid_from": "2026-12-01"}
    response = admin.post("/api/v1/compliance/components/code:defillama-adapters/reviews", json=review)
    assert response.status_code == 409


def test_compliance_and_audit_views(login: Callable[[str], LoggedIn]) -> None:
    lead = login("lead")
    components = lead.client.get("/api/v1/compliance/components", params={"status": "PROHIBITED"}).json()
    assert {c["id"] for c in components} >= {"code:defillama-adapters", "rules:decurity-semgrep-smart-contracts"}
    events = lead.client.get("/api/v1/audit-events", params={"action": "auth.login", "limit": 5}).json()
    assert events["items"] and all(e["action"] == "auth.login" for e in events["items"])
    assert lead.client.get("/api/v1/audit-events/verify").json()["ok"] is True


def test_execution_status_is_honest(login: Callable[[str], LoggedIn]) -> None:
    viewer = login("viewer")
    body = viewer.client.get("/api/v1/system/execution").json()
    assert body["isolated_execution_available"] is False
    assert body["platform"] is None  # platform details are admin-only
    statuses = {e["id"]: e["status"] for e in body["engines"]}
    assert statuses.pop("sentinel-lexical") == "AVAILABLE"
    assert set(statuses.values()) == {"DISABLED_REQUIRES_ISOLATED_EXECUTION"}


@pytest.fixture
def frozen_limiter_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fixed windows reset on the minute; without this a run that crosses a boundary sees a fresh counter."""
    monkeypatch.setattr("sentinel.api.ratelimit.time", SimpleNamespace(monotonic=lambda: 1000.0))


def test_rate_limit(settings: Settings, frozen_limiter_clock: None) -> None:
    limited = settings.model_copy(update={"rate_limit_per_minute": 10})
    with TestClient(create_app(limited, configure_logs=False)) as c:
        codes = [c.get("/healthz").status_code for _ in range(12)]
    assert codes[:10] == [200] * 10
    assert codes[10:] == [429, 429]


def test_login_rate_limit(client: TestClient, frozen_limiter_clock: None) -> None:
    codes = [
        client.post("/api/v1/auth/login", json={"username": "nobody_rl", "password": "x-password-1"}).status_code
        for _ in range(11)
    ]
    assert codes[:10] == [401] * 10 and codes[10] == 429
