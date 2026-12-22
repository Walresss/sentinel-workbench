"""PostgreSQL integration: migrations on a fresh DB, model/schema drift, audit log, compliance policy, artifacts."""

from __future__ import annotations

import uuid
from datetime import date, timedelta
from pathlib import Path

import psycopg
import pytest
import yaml
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from pydantic import SecretStr
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker

from sentinel.audit import service as audit
from sentinel.auth.service import AuthService
from sentinel.compliance import licence_check
from sentinel.compliance.gate import resolve_gated_secret
from sentinel.compliance.policy import PolicyEngine
from sentinel.compliance.registry import load_registry, sync_registry
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.config import BACKEND_ROOT, REPO_ROOT, Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import AuditEvent, Base, ComplianceComponent, ComplianceReview, owned_by_sentinel
from sentinel.db.session import transaction
from sentinel.secrets import SecretStatus

from .conftest import TEST_PASSWORD, drop_database

pytestmark = pytest.mark.integration
REGISTRY = REPO_ROOT / "config" / "compliance" / "registry.yaml"
CORE_TABLES = {
    "app_user", "user_session", "approval", "audit_event", "compliance_component", "compliance_review",
    "provider_config", "provider_quota_usage", "raw_response", "artifact", "job", "job_event",
    # migration 0003
    "chain", "protocol", "contract", "protocol_contract", "discovery_observation", "indexer_cursor", "campaign",
    # migration 0005
    "source_snapshot", "source_file", "contract_evidence", "contract_relation", "source_acquisition",
    # migration 0006
    "tool_run", "tool_finding",
    # migration 0007
    "scope_decision", "validation_run",
    # migration 0009
    "bounty_program", "program_policy", "program_asset", "policy_check", "report_draft", "report_revision",
    "report_export", "report_submission",
    "finding", "finding_source", "finding_change", "finding_annotation", "finding_link", "known_issue_match", "ai_run",
    "ai_output",
}  # fmt: skip


# --- migrations ------------------------------------------------------------------------------------------------


def test_fresh_database_has_core_tables_and_queue_schema(test_database: str) -> None:
    engine = create_engine(test_database)
    try:
        tables = set(inspect(engine).get_table_names())
        assert tables >= CORE_TABLES
        assert {"procrastinate_jobs", "procrastinate_workers", "procrastinate_events"} <= tables
        with engine.connect() as conn:
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0012"
    finally:
        engine.dispose()


def test_models_match_migrated_schema(test_database: str) -> None:
    engine = create_engine(test_database)
    try:
        with engine.connect() as conn:
            context = MigrationContext.configure(
                conn, opts={"compare_type": True, "include_name": owned_by_sentinel}
            )  # Procrastinate's tables come from its own pinned schema (migration 0002)
            diff = compare_metadata(context, Base.metadata)
        assert diff == []
    finally:
        engine.dispose()


def test_downgrade_and_upgrade_round_trip(settings: Settings) -> None:
    url = settings.sqlalchemy_url
    admin = settings.libpq_url.rsplit("/", 1)[0] + "/postgres"
    name = f"sentinel_rt_{uuid.uuid4().hex[:8]}"
    with psycopg.connect(admin, autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{name}"')
    try:
        config = Config(str(BACKEND_ROOT / "alembic.ini"))
        config.attributes["db_url"] = url.rsplit("/", 1)[0] + f"/{name}"
        command.upgrade(config, "head")
        command.downgrade(config, "base")
        engine = create_engine(config.attributes["db_url"])
        try:
            leftover = set(inspect(engine).get_table_names()) - {"alembic_version"}
        finally:
            engine.dispose()
        assert leftover == set()
        command.upgrade(config, "head")
    finally:
        drop_database(admin, name)


# --- audit ---------------------------------------------------------------------------------------------------


def test_audit_chain_and_append_only(factory: sessionmaker[Session]) -> None:
    with transaction(factory) as session:
        for i in range(3):
            audit.record(session, actor_type="system", actor_id=None, action="test.event", object_type="test",
                         object_id=str(i), details={"i": i, "password": "must-not-be-stored"})  # fmt: skip
    with transaction(factory) as session:
        assert audit.verify_chain(session).ok
        stored = session.execute(select(AuditEvent).where(AuditEvent.action == "test.event")).scalars().first()
        assert stored is not None and stored.details["password"] == "***"

    for statement in ("UPDATE audit_event SET action = 'x'", "DELETE FROM audit_event", "TRUNCATE audit_event"):
        with pytest.raises(DBAPIError, match="append-only"), transaction(factory) as session:
            session.execute(text(statement))


def test_audit_hash_chain_detects_tampering(factory: sessionmaker[Session]) -> None:
    """The trigger stops application code; the hash chain detects changes made by someone who bypasses it."""
    with transaction(factory) as session:
        audit.record(session, actor_type="system", actor_id=None, action="test.tamper", object_type="test",
                     object_id=None, details={"v": 1})  # fmt: skip
    session = factory()
    try:
        session.execute(text("ALTER TABLE audit_event DISABLE TRIGGER audit_event_no_update_delete"))
        session.execute(text("UPDATE audit_event SET details = '{\"v\": 2}' WHERE action = 'test.tamper'"))
        result = audit.verify_chain(session)
        assert not result.ok and result.first_bad_id is not None
    finally:
        session.rollback()  # undo the tampering and the trigger change
        session.close()
    with transaction(factory) as check:
        assert audit.verify_chain(check).ok


# --- compliance ------------------------------------------------------------------------------------------------


def test_registry_loads_and_syncs(factory: sessionmaker[Session]) -> None:
    registry = load_registry(REGISTRY)
    assert len(registry.components) >= 100
    with transaction(factory) as session:
        report = sync_registry(session, registry)
        assert report.upserted == len(registry.components)
        count = session.execute(select(ComplianceComponent)).scalars().all()
        assert len(count) >= len(registry.components)


def test_registry_rejects_invalid_entries(tmp_path: Path) -> None:
    bad = tmp_path / "r.yaml"
    bad.write_text(yaml.safe_dump({"schema_version": 1, "components": [
        {"id": "lib:x", "kind": "library", "name": "x", "commercial_status": "MAYBE",
         "evaluation_allowed": True, "checked_at": "2026-12-14"}]}), encoding="utf-8")  # fmt: skip
    with pytest.raises(ValueError, match="commercial_status"):
        load_registry(bad)


@pytest.fixture
def reviewer(factory: sessionmaker[Session], settings: Settings) -> uuid.UUID:
    with transaction(factory) as session:
        user = AuthService(session, settings).create_user(
            username=f"rev_{uuid.uuid4().hex[:8]}", display_name="r", role="admin", password=TEST_PASSWORD,
            created_by=None,
        )  # fmt: skip
        return user.id


def _review(session: Session, component: str, review_type: str, by: uuid.UUID, **kw: object) -> None:
    session.add(ComplianceReview(component_id=component, review_type=review_type, reference="TEST-REF-1",
                                 valid_from=kw.get("valid_from", date(2026, 1, 1)),
                                 valid_until=kw.get("valid_until"), recorded_by=by))  # fmt: skip
    session.flush()


def test_policy_default_deny(factory: sessionmaker[Session]) -> None:
    with transaction(factory) as session:
        sync_registry(session, load_registry(REGISTRY))
        policy = PolicyEngine(session)
        unknown = policy.evaluate("api:not-registered", "commercial", "fetch")
        assert not unknown.allowed and unknown.reason.startswith("UNKNOWN_COMPONENT")
        review_required = policy.evaluate("api:sourcify", "commercial", "fetch")
        assert not review_required.allowed and "legal_review" in review_required.reason
        assert not policy.evaluate("model:anthropic-api", "commercial", "ai_processing").allowed
        assert not policy.evaluate("rules:decurity-semgrep-smart-contracts", "evaluation", "analyze").allowed
        assert policy.evaluate("lib:fastapi", "commercial", "analyze").allowed
        assert policy.evaluate("internal:demo-task", "commercial", "analyze").allowed


def test_policy_reviews_unlock_gated_components(factory: sessionmaker[Session], reviewer: uuid.UUID) -> None:
    session = factory()
    try:
        sync_registry(session, load_registry(REGISTRY))
        policy = PolicyEngine(session, today=date(2026, 12, 14))
        # REQUIRES_PAID_PLAN: commercial needs paid_plan; evaluation needs operator acknowledgement
        assert not policy.evaluate("api:etherscan-v2", "commercial", "fetch").allowed
        assert not policy.evaluate("api:etherscan-v2", "evaluation", "fetch").allowed
        _review(session, "api:etherscan-v2", "operator_acknowledgement", reviewer)
        assert policy.evaluate("api:etherscan-v2", "evaluation", "fetch").allowed
        assert not policy.evaluate("api:etherscan-v2", "commercial", "fetch").allowed
        _review(session, "api:etherscan-v2", "paid_plan", reviewer)
        assert policy.evaluate("api:etherscan-v2", "commercial", "fetch").allowed
        # expired legal review does not count
        _review(session, "api:sourcify", "legal_review", reviewer, valid_until=date(2026, 6, 30))
        assert not policy.evaluate("api:sourcify", "commercial", "fetch").allowed
        # evaluation_allowed=false cannot be unlocked by an acknowledgement
        _review(session, "api:defillama-public", "operator_acknowledgement", reviewer)
        assert not policy.evaluate("api:defillama-public", "evaluation", "fetch").allowed
        # model providers accept a data processing agreement
        _review(session, "model:anthropic-api", "data_processing_agreement", reviewer)
        assert policy.evaluate("model:anthropic-api", "commercial", "ai_processing").allowed
        # PROHIBITED stays prohibited
        _review(session, "code:defillama-adapters", "legal_review", reviewer)
        assert not policy.evaluate("code:defillama-adapters", "commercial", "analyze").allowed
    finally:
        session.rollback()
        session.close()


class SpySecrets:
    name = "spy"

    def __init__(self, value: str | None) -> None:
        self.calls: list[str] = []
        self._value = value

    def get(self, ref: str) -> SecretStr | None:
        self.calls.append(ref)
        return SecretStr(self._value) if self._value else None

    def describe(self) -> list[SecretStatus]:
        return []


def test_policy_gate_blocks_before_secret_resolution(factory: sessionmaker[Session]) -> None:
    with transaction(factory) as session:
        sync_registry(session, load_registry(REGISTRY))
        policy = PolicyEngine(session)
        spy = SpySecrets("would-be-api-key")
        with pytest.raises(SentinelError) as info:
            resolve_gated_secret(policy, spy, component_id="api:etherscan-v2", secret_ref="etherscan_api_key",
                                 usage_mode="commercial", purpose="fetch")  # fmt: skip
        assert info.value.error_class == ErrorClass.POLICY_BLOCKED
        assert spy.calls == []  # the secret was never looked up
        denied = session.execute(
            select(AuditEvent).where(AuditEvent.action == "policy.denied", AuditEvent.object_id == "api:etherscan-v2")
        ).scalars().all()  # fmt: skip
        assert denied

        allowed = resolve_gated_secret(policy, spy, component_id="data:ethereum-lists-chains", secret_ref="x_key",
                                       usage_mode="commercial", purpose="fetch")  # fmt: skip
        assert allowed.get_secret_value() == "would-be-api-key" and spy.calls == ["x_key"]
        with pytest.raises(SentinelError) as missing:
            resolve_gated_secret(policy, SpySecrets(None), component_id="data:ethereum-lists-chains",
                                 secret_ref="x_key", usage_mode="commercial", purpose="fetch")  # fmt: skip
        assert missing.value.error_class == ErrorClass.NOT_CONFIGURED


def _audit_count(factory: sessionmaker[Session], action: str, object_id: str | None = None) -> int:
    with factory() as session:
        stmt = select(AuditEvent).where(AuditEvent.action == action)
        if object_id is not None:
            stmt = stmt.where(AuditEvent.object_id == object_id)
        return len(session.execute(stmt).scalars().all())


def test_policy_denials_survive_the_callers_rollback(factory: sessionmaker[Session]) -> None:
    """A direct policy rejection leaves exactly one durable audit event in every outcome."""
    tag = uuid.uuid4().hex[:8]

    def component(case: str) -> str:
        return f"test:kl044-{case}-{tag}"  # unknown ids are always denied

    def lock_chain(session: Session, marker: str) -> None:
        audit.record(session, actor_type="system", actor_id=None, action=marker, object_type="test", object_id=tag)

    # 1. caller holds no audit lock and rolls back
    with pytest.raises(SentinelError), transaction(factory) as session:
        PolicyEngine(session).require(component("rollback"), "commercial", "fetch")
    assert _audit_count(factory, "policy.denied", component("rollback")) == 1

    # 2. caller already appended audit events (holds the chain lock) and rolls back
    def locked_then_denied() -> None:
        with transaction(factory) as session:
            lock_chain(session, f"test.kl044.discarded.{tag}")
            PolicyEngine(session).require(component("locked-rollback"), "commercial", "fetch")

    with pytest.raises(SentinelError):
        locked_then_denied()
    assert _audit_count(factory, "policy.denied", component("locked-rollback")) == 1
    assert _audit_count(factory, f"test.kl044.discarded.{tag}") == 0  # the caller's own events did roll back

    # 3. caller holds the chain lock, handles the denial and commits: one copy, not two
    with transaction(factory) as session:
        lock_chain(session, f"test.kl044.kept.{tag}")
        with pytest.raises(SentinelError):
            PolicyEngine(session).require(component("locked-commit"), "commercial", "fetch")
    assert _audit_count(factory, "policy.denied", component("locked-commit")) == 1
    assert _audit_count(factory, f"test.kl044.kept.{tag}") == 1

    # 4. session closed without commit or rollback (the API request pattern)
    session = factory()
    try:
        lock_chain(session, f"test.kl044.closed.{tag}")
        with pytest.raises(SentinelError):
            PolicyEngine(session).require(component("locked-close"), "commercial", "fetch")
    finally:
        session.close()
    assert _audit_count(factory, "policy.denied", component("locked-close")) == 1

    # 5. caller holds no audit lock and commits
    with transaction(factory) as session:
        with pytest.raises(SentinelError):
            PolicyEngine(session).require(component("commit"), "commercial", "fetch")
        session.execute(text("SELECT 1"))
    assert _audit_count(factory, "policy.denied", component("commit")) == 1

    with factory() as session:
        assert audit.verify_chain(session).ok  # the extra writers never forked the hash chain


def test_removed_registry_entries_become_prohibited(factory: sessionmaker[Session], tmp_path: Path) -> None:
    session = factory()
    try:
        session.add(ComplianceComponent(id="lib:ghost", kind="library", name="ghost", commercial_status="ALLOWED",
                                        evaluation_allowed=True, registry_revision="old"))  # fmt: skip
        session.flush()
        report = sync_registry(session, load_registry(REGISTRY))
        assert "lib:ghost" in report.stale_ids
        assert not PolicyEngine(session).evaluate("lib:ghost", "commercial", "analyze").allowed
    finally:
        session.rollback()
        session.close()


def test_licence_check_passes_and_detects_unregistered(tmp_path: Path) -> None:
    problems, checked = licence_check.check(REGISTRY)
    assert checked > 30
    assert problems == []
    data = yaml.safe_load(REGISTRY.read_text(encoding="utf-8"))
    data["components"] = [c for c in data["components"] if c.get("distribution") != "fastapi"]
    reduced = tmp_path / "registry.yaml"
    reduced.write_text(yaml.safe_dump(data), encoding="utf-8")
    problems, _ = licence_check.check(reduced)
    assert [p.distribution for p in problems] == ["fastapi"]


# --- artifacts -------------------------------------------------------------------------------------------------


def test_artifact_store_dedupes_and_verifies(factory: sessionmaker[Session], tmp_path: Path) -> None:
    store = FilesystemArtifactStore(tmp_path / "store")
    with transaction(factory) as session:
        first = store.put(session, b"hello sentinel " + uuid.uuid4().bytes, "text/plain", max_bytes=1024)
        again = store.put(session, store.read(session, first.id), "text/plain", max_bytes=1024)
        assert again.id == first.id
        with pytest.raises(SentinelError):
            store.put(session, b"x" * 2048, "text/plain", max_bytes=1024)
    (tmp_path / "store" / first.sha256_hex[:2] / first.sha256_hex).write_bytes(b"tampered")
    with transaction(factory) as session, pytest.raises(SentinelError) as info:
        store.read(session, first.id)
    assert info.value.error_class == ErrorClass.INVALID_RESPONSE


def test_review_dates(factory: sessionmaker[Session], reviewer: uuid.UUID) -> None:
    session = factory()
    try:
        sync_registry(session, load_registry(REGISTRY))
        future = date.today() + timedelta(days=30)
        _review(session, "dataset:sourcify-parquet", "legal_review", reviewer, valid_from=future)
        assert not PolicyEngine(session).evaluate("dataset:sourcify-parquet", "commercial", "fetch").allowed
    finally:
        session.rollback()
        session.close()
