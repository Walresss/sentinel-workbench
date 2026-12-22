"""Behaviour of the repository layer and the service methods the API routes delegate to (PostgreSQL)."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy.orm import Session, sessionmaker

from sentinel.audit import service as audit
from sentinel.auth.service import AuthService
from sentinel.compliance.registry import load_registry, sync_registry
from sentinel.compliance.service import ComplianceService
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.config import REPO_ROOT, Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.ids import new_token, sha256_bytes, uuid7
from sentinel.db.models import UserSession
from sentinel.db.repositories import (
    AuditRepository,
    ComplianceRepository,
    JobRepository,
    SystemRepository,
    UserRepository,
)
from sentinel.db.session import transaction
from sentinel.jobs.service import JobService
from sentinel.sandbox import DisabledSandboxRunner
from sentinel.system.readiness import ReadinessService

from .conftest import LoggedIn

pytestmark = pytest.mark.integration
REGISTRY = REPO_ROOT / "config" / "compliance" / "registry.yaml"
SANDBOX = DisabledSandboxRunner(runtime="disabled", reason="test")


@pytest.fixture(scope="module", autouse=True)
def _registry(factory: sessionmaker[Session]) -> None:
    with transaction(factory) as session:
        sync_registry(session, load_registry(REGISTRY))


def _job_values(job_type: str) -> dict[str, Any]:
    return {
        "id": uuid7(),
        "job_type": job_type,
        "idempotency_key": str(uuid.uuid4()),
        "state": "PENDING",
        "pool": "core",
        "priority": 0,
        "input": {},
        "max_attempts": 1,
        "timeout_seconds": 10,
        "usage_mode": "commercial",
    }


def test_job_repository_keyset_pagination(factory: sessionmaker[Session]) -> None:
    job_type = f"test.page.{uuid.uuid4().hex[:6]}"
    with transaction(factory) as session:
        repo = JobRepository(session)
        created = [repo.insert_if_absent(_job_values(job_type)) for _ in range(5)]
        assert all(created)
        duplicate = _job_values(job_type) | {"idempotency_key": "same"}
        assert repo.insert_if_absent(duplicate) is not None
        assert repo.insert_if_absent(duplicate | {"id": uuid7()}) is None  # conflict on (job_type, key)
    seen: list[uuid.UUID] = []
    cursor: uuid.UUID | None = None
    with factory() as session:
        repo = JobRepository(session)
        while True:
            page = repo.page(state=None, job_type=job_type, limit=2, cursor=cursor)
            seen.extend(j.id for j in page.items)
            if page.next_cursor is None:
                break
            cursor = uuid.UUID(page.next_cursor)
        assert len(seen) == 6 and len(set(seen)) == 6
        assert seen == sorted(seen, reverse=True)  # newest first (UUIDv7)
        assert repo.page(state="SUCCEEDED", job_type=job_type, limit=10, cursor=None).items == []


def test_job_service_get_and_list(factory: sessionmaker[Session], queue_app: Any) -> None:
    with transaction(factory) as session:
        svc = JobService(session, queue_app=queue_app, sandbox=SANDBOX)
        result = svc.submit(
            job_type="demo.echo",
            idempotency_key=f"t:{uuid.uuid4()}",
            payload={"message": "x"},
            requested_by=None,
            correlation_id=None,
            usage_mode="commercial",
            actor_type="system",
        )
        job, events = svc.get(result.job.id)
        assert job.state == "QUEUED" and [e.to_state for e in events] == ["PENDING", "QUEUED"]
        assert svc.list_jobs(job_type="demo.echo", limit=1).items[0].job_type == "demo.echo"
        with pytest.raises(SentinelError) as info:
            svc.get(uuid.uuid4())
        assert info.value.error_class == ErrorClass.NOT_FOUND


def test_compliance_repository_and_service(
    factory: sessionmaker[Session], make_user: Callable[[str], str], settings: Settings
) -> None:
    session = factory()
    try:
        repo, svc = ComplianceRepository(session), ComplianceService(session)
        prohibited = svc.list_components(status="PROHIBITED")
        assert prohibited and all(c.commercial_status == "PROHIBITED" for c in prohibited)
        assert all(c.kind == "library" for c in svc.list_components(kind="library"))
        assert repo.count() >= len(load_registry(REGISTRY).components)

        admin = UserRepository(session).get_by_username_for_update(make_user("admin"))
        assert admin is not None
        review = svc.record_review(
            "data:l2beat",
            review_type="legal_review",
            reference="MEMO-REPO-1",
            scope_note="",
            valid_from=date(2026, 1, 1),
            valid_until=date(2026, 6, 30),
            recorded_by=admin.id,
        )
        assert repo.active_review_types("data:l2beat", date(2026, 3, 1)) == {"legal_review"}
        assert repo.active_review_types("data:l2beat", date(2026, 7, 1)) == set()
        detail = svc.get_component("data:l2beat")
        assert [r.id for r in detail.reviews] == [review.id]
        assert AuditRepository(session).page(action="compliance.review_recorded", limit=1, cursor=None).items

        cases: list[tuple[dict[str, Any], ErrorClass]] = [
            ({"component_id": "api:none"}, ErrorClass.NOT_FOUND),
            ({"component_id": "data:l2beat", "valid_until": date(2025, 1, 1)}, ErrorClass.INVALID_INPUT),
            ({"component_id": "code:blockscout"}, ErrorClass.CONFLICT),
        ]
        for kwargs, error in cases:
            args: dict[str, Any] = {
                "review_type": "legal_review",
                "reference": "R",
                "scope_note": "",
                "valid_from": date(2026, 1, 1),
                "valid_until": None,
                "recorded_by": admin.id,
            }
            args.update(kwargs)
            with pytest.raises(SentinelError) as info:
                svc.record_review(args.pop("component_id"), **args)
            assert info.value.error_class == error
        with pytest.raises(SentinelError):
            svc.get_component("api:none")
    finally:
        session.rollback()
        session.close()


def test_audit_repository_paging_and_chain_head(factory: sessionmaker[Session]) -> None:
    action = f"test.page.{uuid.uuid4().hex[:6]}"
    with transaction(factory) as session:
        last = None
        for i in range(3):
            last = audit.record(
                session, actor_type="system", actor_id=None, action=action, object_type="t", object_id=str(i)
            )
        assert last is not None and AuditRepository(session).last_hash() == last.row_hash
    with factory() as session:
        first = audit.list_events(session, action=action, limit=2, cursor=None)
        assert [e.object_id for e in first.items] == ["2", "1"] and first.next_cursor
        rest = audit.list_events(session, action=action, limit=2, cursor=int(first.next_cursor))
        assert [e.object_id for e in rest.items] == ["0"] and rest.next_cursor is None


def test_user_repository_sessions(
    factory: sessionmaker[Session], make_user: Callable[[str], str], settings: Settings
) -> None:
    username = make_user("viewer")
    now = datetime.now(UTC)
    with transaction(factory) as session:
        users = UserRepository(session)
        user = users.get_by_username_for_update(username)
        assert user is not None and users.username_exists(username) and not users.username_exists("nobody_x")
        tokens = {name: new_token() for name in ("valid", "expired", "revoked")}
        for name, token in tokens.items():
            users.add_session(
                UserSession(
                    user_id=user.id,
                    token_hash=sha256_bytes(token),
                    csrf_secret_hash=sha256_bytes("c"),
                    idle_expires_at=now + (timedelta(minutes=-1) if name == "expired" else timedelta(minutes=5)),
                    absolute_expires_at=now + timedelta(hours=1),
                    revoked_at=now if name == "revoked" else None,
                )
            )
    with factory() as session:
        users = UserRepository(session)
        assert users.find_valid_session(sha256_bytes(tokens["valid"]), now) is not None
        assert users.find_valid_session(sha256_bytes(tokens["expired"]), now) is None
        assert users.find_valid_session(sha256_bytes(tokens["revoked"]), now) is None
        auth = AuthService(session, settings)
        assert username in [u.username for u in auth.list_users()]
        names = [u.username for u in auth.list_users()]
        assert names == sorted(names)
        with pytest.raises(SentinelError) as info:
            auth.get_user(uuid.uuid4())
        assert info.value.error_class == ErrorClass.NOT_FOUND


def test_system_repository_probes(factory: sessionmaker[Session]) -> None:
    with factory() as session:
        system = SystemRepository(session)
        assert system.server_version().startswith("18")
        session.rollback()
        assert system.migration_revisions() == {"0012"}
        assert system.queue_schema_present() is True
        assert system.live_worker_count(60) >= 0


def test_readiness_service(factory: sessionmaker[Session], settings: Settings, tmp_path: Any) -> None:
    from sentinel.api.app import alembic_heads

    registry = load_registry(REGISTRY)
    good = ReadinessService(
        factory=factory,
        registry=registry,
        alembic_heads=alembic_heads(),
        artifacts=FilesystemArtifactStore(tmp_path / "a"),
        sandbox=SANDBOX,
    ).check()
    assert good.ready and good.checks["database"].ok and not good.checks["isolated_execution"].ok
    stale_heads = ReadinessService(
        factory=factory,
        registry=registry,
        alembic_heads=frozenset({"9999"}),
        artifacts=FilesystemArtifactStore(tmp_path / "b"),
        sandbox=SANDBOX,
    ).check()
    assert not stale_heads.ready and not stale_heads.checks["migrations"].ok
    assert stale_heads.checks["database"].ok  # a failed probe does not poison the others


def test_routes_delegate_to_services(login: Callable[[str], LoggedIn], monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    def fake_list(self: ComplianceService, *, status: str | None = None, kind: str | None = None) -> list[Any]:
        calls.append({"status": status, "kind": kind})
        return []

    monkeypatch.setattr(ComplianceService, "list_components", fake_list)
    viewer = login("viewer")
    response = viewer.client.get("/api/v1/compliance/components", params={"status": "ALLOWED", "kind": "tool"})
    assert response.status_code == 200 and response.json() == []
    assert calls == [{"status": "ALLOWED", "kind": "tool"}]
