"""Unit tests without a database: config validation, redaction, ids, backoff, state machine, secrets."""

from __future__ import annotations

import io
import json
import logging
import os
from pathlib import Path

import psycopg
import pytest
from procrastinate.exceptions import ConnectorException
from psycopg_pool import PoolTimeout
from pydantic import ValidationError

from sentinel.auth.passwords import check_password_policy, hash_password, verify_password
from sentinel.auth.permissions import ROLE_PERMISSIONS, Permission, has_permission
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.ids import uuid7
from sentinel.core.logging import JsonFormatter, correlation_id_var, redact, register_secret
from sentinel.jobs.types import TERMINAL, TRANSITIONS, JobState, backoff_seconds, can_transition
from sentinel.secrets import ChainSecretProvider, EnvSecretProvider, FileSecretProvider
from sentinel.worker import RECONNECT_SECONDS, keep_running

PG = "postgresql+psycopg://u:p@127.0.0.1:5432/db"


def settings(**kw: object) -> Settings:
    return Settings(_env_file=None, **{"database_url": PG, **kw})  # type: ignore[arg-type]


# --- config --------------------------------------------------------------------------------------------------


def test_database_url_is_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SENTINEL_DATABASE_URL", raising=False)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_only_postgres_urls_are_accepted() -> None:
    with pytest.raises(ValidationError):
        settings(database_url="sqlite:///x.db")


def test_secret_url_not_in_repr() -> None:
    s = settings(database_url="postgresql+psycopg://user:hunter2-secret@127.0.0.1/db")
    assert "hunter2-secret" not in repr(s)
    assert "hunter2-secret" not in str(s.model_dump())


def test_exec_queue_requires_a_sandbox() -> None:
    with pytest.raises(ValidationError, match="exec"):
        settings(worker_queues=("core", "exec"))


@pytest.mark.skipif(os.name != "nt", reason="Windows tier rule")
def test_windows_tier_refuses_container_runtimes() -> None:
    with pytest.raises(ValidationError, match="ADR-034"):
        settings(sandbox_runtime="podman")


def test_non_local_binding_needs_secure_cookies() -> None:
    with pytest.raises(ValidationError, match="localhost"):
        settings(api_host="0.0.0.0", usage_mode="commercial")  # noqa: S104 - asserting this is rejected
    secure = settings(api_host="0.0.0.0", cookie_secure=True, usage_mode="commercial")  # noqa: S104
    assert secure.api_host == "0.0.0.0"  # noqa: S104
    # ADR-036: personal research mode never binds beyond loopback (third-party data must not be exposed publicly)
    with pytest.raises(ValidationError, match="DefiLlama"):
        settings(api_host="0.0.0.0", cookie_secure=True)  # noqa: S104


def test_stall_timeout_must_exceed_heartbeats() -> None:
    with pytest.raises(ValidationError, match="heartbeat"):
        settings(job_stall_timeout_seconds=5, worker_heartbeat_seconds=2)


def test_defaults_are_safe() -> None:
    s = settings()
    assert s.usage_mode == "personal_non_commercial_research"  # ADR-036
    assert settings(usage_mode="PERSONAL_NON_COMMERCIAL_RESEARCH").usage_mode == "personal_non_commercial_research"
    assert s.sandbox_runtime == "disabled"
    assert s.api_host == "127.0.0.1"
    assert "exec" not in s.worker_queues


# --- logging redaction ---------------------------------------------------------------------------------------


def test_registered_secret_is_masked_everywhere() -> None:
    register_secret("s3cr3t-value-123")
    assert redact("token is s3cr3t-value-123 ok") == "token is *** ok"


@pytest.mark.parametrize(
    ("raw", "leak"),
    [
        ("Authorization: Bearer abc.def.ghi", "abc.def.ghi"),
        ("postgresql://app:pa55word@host/db", "pa55word"),
        ("GET /x?apikey=KEY123456&b=1", "KEY123456"),
        ('{"password": "pw-plain-1"}', "pw-plain-1"),
        ("api_key=ZZZ999ZZZ", "ZZZ999ZZZ"),
    ],
)
def test_pattern_redaction(raw: str, leak: str) -> None:
    assert leak not in redact(raw)


def test_json_log_lines_are_redacted_and_correlated() -> None:
    register_secret("db-password-xyz")
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    log = logging.getLogger("test.redaction")
    log.handlers = [handler]
    log.propagate = False
    token = correlation_id_var.set("req-123456")
    try:
        log.warning("connect failed for %s", "postgresql://u:db-password-xyz@h/d", extra={"note": "db-password-xyz"})
    finally:
        correlation_id_var.reset(token)
    line = stream.getvalue()
    assert "db-password-xyz" not in line
    payload = json.loads(line)
    assert payload["correlation_id"] == "req-123456"
    assert payload["level"] == "WARNING"


def test_secret_providers_register_values_for_redaction(tmp_path: Path) -> None:
    env = EnvSecretProvider({"SENTINEL_SECRET__EXPLORER_KEY": "env-secret-value-1"})
    value = env.get("explorer_key")
    assert value is not None and value.get_secret_value() == "env-secret-value-1"
    assert "env-secret-value-1" not in repr(value)
    assert "env-secret-value-1" not in redact("x env-secret-value-1 y")


# --- secrets ---------------------------------------------------------------------------------------------------


def test_secret_refs_are_validated(tmp_path: Path) -> None:
    provider = FileSecretProvider(tmp_path)
    for bad in ("../etc/passwd", "UPPER", "a/b", "", "x" * 65, "..\\x"):
        with pytest.raises(SentinelError) as info:
            provider.get(bad)
        assert info.value.error_class == ErrorClass.INVALID_INPUT


def test_file_and_chain_providers(tmp_path: Path) -> None:
    (tmp_path / "rpc_url").write_text("file-secret-value\n", encoding="utf-8")
    chain = ChainSecretProvider([EnvSecretProvider({}), FileSecretProvider(tmp_path)])
    got = chain.get("rpc_url")
    assert got is not None and got.get_secret_value() == "file-secret-value"
    assert chain.get("missing_ref") is None
    described = chain.describe()
    assert [(d.ref, d.configured) for d in described] == [("rpc_url", True)]
    assert "file-secret-value" not in repr(described)


# --- ids, backoff, state machine -----------------------------------------------------------------------------


def test_uuid7_layout_and_order() -> None:
    ids = [uuid7() for _ in range(200)]
    assert all(u.version == 7 for u in ids)
    assert all(u.variant == "specified in RFC 4122" for u in ids)
    assert len(set(ids)) == 200
    ms = [u.int >> 80 for u in ids]
    assert ms == sorted(ms)


def test_backoff_grows_and_is_capped() -> None:
    delays = [backoff_seconds(n, base=5, cap=900) for n in range(1, 12)]
    assert 4.0 <= delays[0] <= 6.0
    assert 8.0 <= delays[1] <= 12.0
    assert max(delays) <= 900 * 1.2
    assert backoff_seconds(3, base=5, cap=900, retry_after=42) == 42


def test_terminal_states_have_no_exit() -> None:
    for state in TERMINAL:
        assert state not in TRANSITIONS
        for dst in JobState:
            assert not can_transition(state, dst)


@pytest.mark.parametrize(
    ("src", "dst", "ok"),
    [
        (JobState.PENDING, JobState.QUEUED, True),
        (JobState.QUEUED, JobState.RUNNING, True),
        (JobState.RUNNING, JobState.RETRY_WAIT, True),
        (JobState.RETRY_WAIT, JobState.QUEUED, True),
        (JobState.RUNNING, JobState.STALLED, True),
        (JobState.STALLED, JobState.QUEUED, True),
        (JobState.QUEUED, JobState.SUCCEEDED, False),
        (JobState.PENDING, JobState.RUNNING, False),
        (JobState.RETRY_WAIT, JobState.RUNNING, False),
        (JobState.RUNNING, JobState.CANCELLED, False),
    ],
)
def test_transitions(src: JobState, dst: JobState, ok: bool) -> None:
    assert can_transition(src, dst) is ok


# --- auth primitives -------------------------------------------------------------------------------------------


def test_password_hashing_is_argon2id() -> None:
    hashed = hash_password("a-long-enough-password")
    assert hashed.startswith("$argon2id$")
    assert verify_password("a-long-enough-password", hashed)[0]
    assert not verify_password("wrong-password-here", hashed)[0]
    assert not verify_password("anything", None)[0]


def test_password_policy() -> None:
    with pytest.raises(ValueError, match="at least"):
        check_password_policy("short", min_length=12, username="alice")
    with pytest.raises(ValueError, match="username"):
        check_password_policy("alice-is-my-password", min_length=12, username="alice")
    check_password_policy("a-good-long-passphrase", min_length=12, username="alice")


def test_permission_matrix() -> None:
    assert has_permission("viewer", Permission.READ)
    assert not has_permission("viewer", Permission.JOB_CREATE)
    assert has_permission("analyst", Permission.JOB_CREATE)
    assert not has_permission("analyst", Permission.AUDIT_READ)
    assert has_permission("lead", Permission.AUDIT_READ)
    assert not has_permission("lead", Permission.USERS_MANAGE)
    assert ROLE_PERMISSIONS["admin"] == frozenset(Permission)
    assert not has_permission("nobody", Permission.READ)


# --- worker ---------------------------------------------------------------------------------------------------


def test_the_worker_runs_again_however_the_database_was_lost() -> None:
    rounds: list[Exception | None] = [
        ConnectorException("lost"), PoolTimeout("still away"), psycopg.OperationalError("refused"), None,
    ]  # fmt: skip
    waits: list[float] = []

    def once() -> None:
        problem = rounds.pop(0)
        if problem:
            raise problem

    keep_running(once, reached=lambda: True, ends_when_done=True, gives_up=False, sleep=waits.append)
    assert rounds == [] and waits == [RECONNECT_SECONDS] * 3

    for reached, gives_up in ((False, False), (True, True)):  # never got there, or asked to run only once
        rounds = [PoolTimeout("away"), None]
        with pytest.raises(PoolTimeout):
            keep_running(once, reached=lambda r=reached: r, ends_when_done=True, gives_up=gives_up)  # type: ignore[misc]
