"""Validation on PostgreSQL: scope gate, recorded requests, evidence, findings, database guards, API, CLI.

The first group uses the real configuration of this host: no isolated tier, so every run ends BLOCKED. The other tests
use ``ScriptedRunner``, which executes nothing and returns synthetic reports. No test shows that Foundry, the EVM or
an isolated runner works.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from sentinel import cli
from sentinel.auth.permissions import Permission
from sentinel.auth.service import AuthService
from sentinel.core.config import Settings
from sentinel.core.errors import SentinelError
from sentinel.core.platform import IS_WINDOWS
from sentinel.db.session import transaction
from sentinel.jobs.queue import deferral_app
from sentinel.jobs.service import JobService
from sentinel.sandbox import build_sandbox_runner
from sentinel.validation.fixtures import load_fixtures
from sentinel.validation.framework import FOUNDRY

from . import test_findings_integration as findings
from .conftest import LoggedIn
from .test_findings_integration import CITED, RISKY, Lab, ScriptedModel, call, proposals, research
from .validation_support import (
    DIGEST,
    NOT_SHOWN,
    SHOWN,
    TEST_SOURCE,
    VERSION,
    Engine,
    ScriptedRunner,
    case,
    forge,
    result,
    scripted,
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not IS_WINDOWS, reason="the built-in scanner's limited process uses Windows Job Objects"),
]

# the laboratory of the finding tests: a contract whose uploaded source was really scanned
ready, lab, local_model = findings.ready, findings.lab, findings.local_model


@pytest.fixture
def finding(lab: Lab) -> str:
    lab.version({"Risky.sol": RISKY})
    return str(lab.one("tx-origin")["id"])


@pytest.fixture
def engine(lab: Lab) -> Engine:
    return Engine(lab.factory, lab.settings, lab.user.username)


def target_body(finding_id: str, **changes: Any) -> dict[str, Any]:
    return {"kind": "target", "finding_id": finding_id, "statement": "synthetic statement",
            "preconditions": ["synthetic precondition"], "test_source": TEST_SOURCE, **changes}  # fmt: skip


def rows(factory: sessionmaker[Session], query: str, **params: Any) -> list[Any]:
    with factory() as session:
        return list(session.execute(text(query), params).all())


def actions(factory: sessionmaker[Session], object_id: object) -> list[str]:
    query = "SELECT action FROM audit_event WHERE object_id = :o ORDER BY id"
    return [r[0] for r in rows(factory, query, o=str(object_id))]


# --- this host: no isolated tier ------------------------------------------------------------------------------------


def test_a_fixture_request_on_this_host_is_blocked_and_recorded(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_: object, **__: object) -> None:
        raise AssertionError("a process was started")

    listing = lab.user.client.get("/api/v1/validation-fixtures").json()
    assert listing["framework"]["available"] is False
    assert "SANDBOX_UNAVAILABLE" in listing["framework"]["reason"]
    assert {f["id"] for f in listing["fixtures"]} == set(load_fixtures(lab.settings.validation_fixtures_dir))
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    response = lab.user.post("/api/v1/validation-runs", json={"kind": "fixture", "fixture_id": "reentrancy-vulnerable"})
    assert response.status_code == 201, response.text
    run = response.json()
    assert (run["result"], run["job_state"], run["isolation"]) == ("BLOCKED", "BLOCKED", "none")
    assert "SANDBOX_UNAVAILABLE" in run["result_reason"]
    assert (run["framework_version"], run["image_digest"], run["started_at"]) == (None, None, None)
    assert run["live_target"] == "NOT_ASSESSED" and run["proves"].startswith("Nothing")
    assert run["argv"] == list(FOUNDRY.test_command.argv) and run["broadcast"] is False
    stored = lab.user.client.get(f"/api/v1/validation-runs/{run['id']}").json()
    times = {"created_at", "started_at", "finished_at"}  # same moments, other UTC offset
    assert {k: v for k, v in stored.items() if k not in times} == {k: v for k, v in run.items() if k not in times}
    assert lab.user.client.get(f"/api/v1/validation-runs/{run['id']}/evidence").status_code == 404
    assert actions(lab.factory, run["id"]) == ["validation.requested"]
    assert rows(lab.factory, "SELECT procrastinate_job_id FROM job WHERE id = :j", j=run["job_id"]) == [(None,)]


def test_a_permitted_target_is_still_blocked_without_an_isolated_tier(lab: Lab, engine: Engine, finding: str) -> None:
    engine.allow(finding)
    run = lab.user.post("/api/v1/validation-runs", json=target_body(finding)).json()
    assert (run["scope_result"], run["result"]) == ("IN_SCOPE", "BLOCKED")
    assert "SANDBOX_UNAVAILABLE" in run["result_reason"]
    assert lab.detail(finding)["finding"]["validation_state"] == "NOT_VALIDATED"


def test_the_command_line_says_that_nothing_was_validated(
    lab: Lab, finding: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:  # fmt: skip
    monkeypatch.setattr(cli, "get_settings", lambda: lab.settings)
    assert cli.main(["validation-check"]) == 1
    out = capsys.readouterr().out
    assert "reentrancy-safe: files verified" in out and '"available": false' in out
    by = ["--username", lab.user.username]
    assert cli.main(["validation-run", "--fixture", "tx-origin-safe", *by]) == 1
    out = capsys.readouterr().out
    assert "result=BLOCKED" in out and "does not prove: That any live deployment" in out
    run_id = out.split("validation run ")[1].split()[0]
    assert cli.main(["validation-show", "--id", run_id]) == 1 and run_id in capsys.readouterr().out
    assert cli.main(["validation-run", "--fixture", "nope", *by]) == 1
    assert cli.main(["validation-run", "--fixture", "tx-origin-safe", "--username", "nobody"]) == 1
    contract = lab.user.client.get(f"/api/v1/contracts/{lab.contract_id}").json()
    address = contract.get("address") or contract["contract"]["address"]
    capsys.readouterr()
    assert cli.main(["scope-check", "--chain", "1", "--address", address]) == 1
    assert "UNKNOWN (contract: unknown): no programme rules name this contract" in capsys.readouterr().out


# --- scope gate -----------------------------------------------------------------------------------------------------


def blocked_by(lab: Lab, finding_id: str) -> str:
    """Scope answer of a target request that must be refused by the gate."""
    response = lab.user.post("/api/v1/validation-runs", json=target_body(finding_id))
    assert response.status_code == 201, response.text
    run = response.json()
    assert run["result"] == "BLOCKED" and run["result_reason"].startswith("SCOPE_BLOCKED: ")
    stored = rows(lab.factory, "SELECT result, stage FROM scope_decision WHERE id = :d", d=run["scope_decision_id"])
    assert stored == [(run["scope_result"], "request")]
    assert actions(lab.factory, run["scope_decision_id"]) == ["scope.decided"]
    assert rows(lab.factory, "SELECT error_class FROM job WHERE id = :j", j=run["job_id"]) == [("SCOPE_BLOCKED",)]
    return str(run["scope_result"])


def test_a_target_is_blocked_by_default(lab: Lab, finding: str) -> None:
    assert blocked_by(lab, finding) == "UNKNOWN"
    assert "SCOPE_NOT_CONFIRMED" in {g["code"] for g in lab.detail(finding)["evidence_gaps"]}
    assert lab.detail(finding)["finding"]["validation_state"] == "NOT_VALIDATED"


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({"checked_at": timedelta(days=-40), "valid_until": timedelta(days=-1)}, "STALE"),
        ({"checked_at": timedelta(days=-8)}, "STALE"),  # still valid, but nobody looked again for a week
        ({"program_status": "paused"}, "NOT_PERMITTED"),
        ({"program_status": "not_stated"}, "AMBIGUOUS"),
        ({"in_scope": False}, "OUT_OF_SCOPE"),
        ({"status": "pending", "approval_id": None}, "UNKNOWN"),
        ({"local_testing": "forbidden"}, "NOT_PERMITTED"),
        ({"local_testing": "not_stated"}, "AMBIGUOUS"),
    ],
)
def test_expired_or_unclear_permission_blocks(
    lab: Lab, engine: Engine, finding: str, fields: dict[str, Any], expected: str
) -> None:  # fmt: skip
    now = datetime.now(UTC)
    engine.allow(finding, **{k: now + v if isinstance(v, timedelta) else v for k, v in fields.items()})
    assert blocked_by(lab, finding) == expected


def test_viewers_request_nothing(lab: Lab, finding: str, login: Callable[[str], LoggedIn]) -> None:
    viewer = login("viewer")
    assert viewer.post("/api/v1/validation-runs", json=target_body(finding)).status_code == 403
    body = {"kind": "fixture", "fixture_id": "reentrancy-safe"}
    assert viewer.post("/api/v1/validation-runs", json=body).status_code == 403
    assert viewer.client.get(f"/api/v1/contracts/{lab.contract_id}/scope").status_code == 200
    assert viewer.client.post("/api/v1/validation-runs", json=body).status_code == 403  # no CSRF token


# --- requests -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "status"),
    [
        ({"test_source": None}, 422),
        ({"ai_output_id": str(uuid.uuid4())}, 422),  # both
        ({"test_source": None, "ai_output_id": str(uuid.uuid4())}, 422),
        ({"test_source": TEST_SOURCE + "vm.ffi(x);"}, 422),
        ({"test_source": "contract X {}"}, 422),
        ({"preconditions": []}, 422),
        ({"statement": ""}, 422),
        ({"argv": ["forge", "script"]}, 422),
        ({"command": "rm -rf /"}, 422),
        ({"image_digest": DIGEST}, 422),
        ({"network": "host"}, 422),
        ({"finding_id": str(uuid.uuid4())}, 404),
        ({"kind": "shell"}, 422),
    ],
)  # fmt: skip
def test_bad_requests_create_nothing(lab: Lab, finding: str, changes: dict[str, Any], status: int) -> None:
    assert lab.user.post("/api/v1/validation-runs", json={**target_body(finding), **changes}).status_code == status
    assert lab.user.client.get(f"/api/v1/validation-runs?finding_id={finding}").json()["items"] == []


def test_closed_findings_and_unknown_fixtures_are_refused(lab: Lab, finding: str) -> None:
    lab.move(finding, "needs_review")
    lab.move(finding, "rejected", resolution="false_positive")
    assert lab.user.post("/api/v1/validation-runs", json=target_body(finding)).status_code == 409
    missing = {"kind": "fixture", "fixture_id": "../../etc-safe"}
    assert lab.user.post("/api/v1/validation-runs", json=missing).status_code == 404


# --- engine around a scripted runner (nothing is executed) ----------------------------------------------------------


def evidence_of(lab: Lab, run_id: object) -> dict[str, Any]:
    response = lab.user.client.get(f"/api/v1/validation-runs/{run_id}/evidence")
    assert response.status_code == 200 and "attachment" in response.headers["content-disposition"]
    return dict(response.json())


def test_a_result_is_stored_with_its_evidence_and_linked_to_the_finding(
    lab: Lab, engine: Engine, finding: str
) -> None:  # fmt: skip
    engine.allow(finding)
    run_id, job_id, state = engine.request_target(finding)
    assert state == "QUEUED"
    waiting = lab.user.client.get(f"/api/v1/validation-runs/{run_id}").json()
    assert (waiting["result"], waiting["job_state"]) == (None, "QUEUED")
    home = str(Path.home())
    noisy = forge(case(logs=["postgresql://user:hunter2@db/x", home]))
    runner = ScriptedRunner(test=result(noisy, stderr=f"at {tempfile.gettempdir()} password=hunter2".encode()))
    verdict = engine.run(job_id, runner)
    assert verdict.result == "REPRODUCED_LOCALLY"
    run = lab.user.client.get(f"/api/v1/validation-runs/{run_id}").json()
    assert (run["isolation"], run["framework_version"], run["image_digest"]) == ("container", "1.10.1", DIGEST)
    document = evidence_of(lab, run_id)
    assert document["subject"]["finding_id"] == finding and document["subject"]["result_applies_to_finding"]
    assert document["scope"]["result"] == "IN_SCOPE" and document["scope"]["decision_id"] == run["scope_decision_id"]
    assert document["environment"]["broadcast"] is False and document["environment"]["fork_of_live_chain"] is False
    assert document["environment"]["environment_removed"] and document["environment"]["network_isolation_confirmed"]
    assert document["framework"]["reported_version"] == "1.10.1"
    assert document["project"]["test_sha256"] == run["test_sha256"]
    assert {f["path"] for f in document["project"]["files"]} == set(runner.seen)
    assert [c["argv"] for c in document["commands"]] == [
        list(FOUNDRY.version_command.argv), list(FOUNDRY.test_command.argv),
    ]  # fmt: skip
    assert {t["name"] for t in document["tests"]} == {"test_preconditions()", "test_claim()"}
    assert document["live_target"] == "NOT_ASSESSED" and document["does_not_prove"] == run["does_not_prove"]
    assert document["preconditions"] == ["synthetic precondition"] and document["assumptions"]
    raw = json.dumps(document)
    assert "hunter2" not in raw and home.replace("\\", "\\\\") not in raw and "[host path]" in raw
    detail = lab.detail(finding)
    assert detail["finding"]["validation_state"] == "REPRODUCED_LOCALLY"
    assert detail["finding"]["status"] == "new"  # a test result decides nothing; people do
    assert "LIVE_STATE_NOT_ASSESSED" in {g["code"] for g in detail["evidence_gaps"]}
    assert actions(lab.factory, run_id) == [
        "validation.requested", "validation.finished", "finding.validation_recorded",
    ]  # fmt: skip
    # running the job again changes nothing
    again = scripted(NOT_SHOWN)
    assert engine.run(job_id, again).result == "REPRODUCED_LOCALLY" and again.specs == []
    assert lab.detail(finding)["finding"] == detail["finding"]


@pytest.mark.parametrize(
    ("runner", "expected"),
    [
        (ScriptedRunner(test=result(b"", None, timed_out=True)), "TIMED_OUT"),
        (ScriptedRunner(test=result(b"", None, cancelled=True)), "CANCELLED"),
        (ScriptedRunner(test=result(SHOWN, network_isolated=False)), "ERROR"),
        (ScriptedRunner(test=result(SHOWN, environment_removed=False)), "ERROR"),
        (ScriptedRunner(test=result(b"Compiler run failed", 1)), "ERROR"),
        (ScriptedRunner(available=False), "BLOCKED"),
        (ScriptedRunner(version=result(VERSION.replace(b"1.10.1", b"1.9.0"))), "BLOCKED"),
    ],
)
def test_a_run_without_an_answer_leaves_the_finding_unvalidated(
    lab: Lab, engine: Engine, finding: str, runner: ScriptedRunner, expected: str
) -> None:  # fmt: skip
    engine.allow(finding)
    run_id, job_id, _ = engine.request_target(finding)
    assert engine.run(job_id, runner).result == expected
    assert lab.detail(finding)["finding"]["validation_state"] == "NOT_VALIDATED"
    run = lab.user.client.get(f"/api/v1/validation-runs/{run_id}").json()
    assert run["result"] == expected and run["proves"].startswith("Nothing")
    if runner.specs:  # something was executed, so it is kept
        assert evidence_of(lab, run_id)["result"] == expected


def test_permission_is_checked_again_before_execution(lab: Lab, engine: Engine, finding: str) -> None:
    policy_id = engine.allow(finding)
    run_id, job_id, state = engine.request_target(finding)
    assert state == "QUEUED"
    ended = lab.user.post(f"/api/v1/program-policies/{policy_id}/withdrawal", json={"reason": "the programme ended"})
    assert ended.status_code == 200
    runner = ScriptedRunner()
    verdict = engine.run(job_id, runner)
    assert verdict.result == "BLOCKED" and verdict.reason.startswith("SCOPE_BLOCKED") and runner.specs == []
    stages = rows(
        lab.factory,
        "SELECT d.stage, d.result FROM validation_run r JOIN scope_decision d ON d.id = r.scope_decision_id"
        " WHERE r.id = :r",
        r=run_id,
    )
    assert stages == [("execution", "UNKNOWN")]


def test_a_demonstration_never_validates_a_finding(lab: Lab, engine: Engine, finding: str) -> None:
    loaded = load_fixtures(lab.settings.validation_fixtures_dir)
    for fixture_id, output, as_expected in (
        ("tx-origin-vulnerable", SHOWN, True),
        ("tx-origin-safe", NOT_SHOWN, True),
        ("tx-origin-safe", SHOWN, False),
    ):
        run_id, job_id, _ = engine.request(
            lambda service, f=fixture_id: service.prepare_fixture(loaded[f], uuid.UUID(finding))  # type: ignore[misc]
        )
        engine.run(job_id, scripted(output))
        document = evidence_of(lab, run_id)
        assert document["as_expected"] is as_expected and document["scope"]["required"] is False
        assert document["subject"]["result_applies_to_finding"] is False
        assert document["subject"]["fixture_sha256"] == loaded[fixture_id].sha256.hex()
    assert lab.detail(finding)["finding"]["validation_state"] == "NOT_VALIDATED"
    assert "VALIDATION_DISAGREES" not in {g["code"] for g in lab.detail(finding)["evidence_gaps"]}
    page = lab.user.client.get(f"/api/v1/validation-runs?finding_id={finding}&limit=2").json()
    rest = lab.user.client.get(f"/api/v1/validation-runs?finding_id={finding}&cursor={page['next_cursor']}").json()
    assert len(page["items"]) == 2 and len(rest["items"]) == 1
    (only,) = lab.user.client.get("/api/v1/validation-runs?fixture_id=tx-origin-vulnerable&limit=1").json()["items"]
    assert only["fixture_id"] == "tx-origin-vulnerable"


def test_the_newest_result_counts_until_a_person_confirmed_the_finding(
    lab: Lab, engine: Engine, finding: str
) -> None:  # fmt: skip
    def state() -> str:
        return str(lab.detail(finding)["finding"]["validation_state"])

    engine.target_result(finding, SHOWN)
    engine.target_result(finding, NOT_SHOWN)
    assert state() == "NOT_REPRODUCED"
    engine.target_result(finding, SHOWN)
    for to in ("needs_review", "needs_validation"):
        lab.move(finding, to)
    lab.assess(finding, severity={"impact": "low", "likelihood": "low"})
    assert lab.move(finding, "validated_in_test").status_code == 200
    later = engine.target_result(finding, NOT_SHOWN)
    assert state() == "REPRODUCED_LOCALLY" and lab.detail(finding)["finding"]["status"] == "validated_in_test"
    assert "VALIDATION_DISAGREES" in {g["code"] for g in lab.detail(finding)["evidence_gaps"]}
    assert "validation.disagrees" in actions(lab.factory, later)
    refused = lab.move(finding, "report_ready")
    assert refused.status_code == 409 and "newest local test" in refused.json()["detail"]
    engine.target_result(finding, SHOWN)
    assert lab.move(finding, "report_ready").status_code == 200


def test_only_an_accepted_proposal_for_this_finding_can_be_run(
    lab: Lab, engine: Engine, finding: str, local_model: Any
) -> None:  # fmt: skip
    arguments = {"purpose": "Check the caller rule.", "expected_result": "The call reverts.", "references": [CITED],
                 "test_source": TEST_SOURCE}  # fmt: skip
    research(lab, ScriptedModel(call("propose_test_case", **arguments)), finding, "test_proposal")
    (proposal,) = proposals(lab, finding)
    body = target_body(finding, test_source=None, ai_output_id=proposal["id"])
    assert lab.user.post("/api/v1/validation-runs", json=body).status_code == 422
    url = f"/api/v1/ai/outputs/{proposal['id']}/decision"
    lab.user.post(url, json={"decision": "accepted", "reason": "worth a local run"})
    other = {**body, "finding_id": lab.one("delegatecall")["id"]}
    assert lab.user.post("/api/v1/validation-runs", json=other).status_code == 422
    run = lab.user.post("/api/v1/validation-runs", json=body).json()
    assert (run["test_origin"], run["ai_output_id"], run["result"]) == ("ai_proposal", proposal["id"], "BLOCKED")


def test_cancelling_a_waiting_job_means_it_never_runs(lab: Lab, engine: Engine, finding: str) -> None:
    engine.allow(finding)
    run_id, job_id, _ = engine.request_target(finding)
    with transaction(lab.factory) as session:
        JobService(session, queue_app=deferral_app(), sandbox=build_sandbox_runner(lab.settings)).cancel(
            job_id, by=engine.user_id()
        )
    run = lab.user.client.get(f"/api/v1/validation-runs/{run_id}").json()
    assert (run["result"], run["job_state"]) == (None, "CANCELLED")


def test_the_engine_itself_checks_who_asks(
    lab: Lab, engine: Engine, finding: str, make_user: Callable[[str], str]
) -> None:
    """The rule does not depend on the API: a viewer's request is refused below it as well."""
    engine.allow(finding)
    viewer = Engine(lab.factory, lab.settings, make_user("viewer"))
    with pytest.raises(SentinelError, match=r"validation\.request"):
        viewer.request_target(finding)
    assert lab.user.client.get(f"/api/v1/validation-runs?finding_id={finding}").json()["items"] == []


def test_an_unexplained_repeat_is_a_conflict(lab: Lab, engine: Engine, finding: str) -> None:
    from sentinel.jobs.validation import request_validation
    from sentinel.validation.service import ValidationService

    fixture = load_fixtures(lab.settings.validation_fixtures_dir)["reentrancy-safe"]
    key = f"test:repeat:{uuid.uuid4()}"
    for attempt in range(2):
        with transaction(lab.factory) as session:
            principal = AuthService(session, lab.settings).local_principal(engine.username, Permission.READ)
            arguments: Any = (
                session, engine.store, deferral_app(), build_sandbox_runner(lab.settings), lab.settings,
                ValidationService(session, engine.store).prepare_fixture(fixture, None),
            )  # fmt: skip
            kw: Any = {"principal": principal, "key": key, "correlation_id": None}
            if attempt == 0:
                request_validation(*arguments, **kw)
            else:
                with pytest.raises(SentinelError, match="already requested"):
                    request_validation(*arguments, **kw)


# --- the database refuses what must never be stored -----------------------------------------------------------------


def copy_run(factory: sessionmaker[Session], run_id: object, changes: dict[str, str]) -> None:
    """Insert a copy of a run with some columns replaced by SQL expressions (synthetic, must be refused)."""
    names = [
        r[0]
        for r in rows(factory, "SELECT column_name FROM information_schema.columns WHERE table_name = 'validation_run'")
    ]
    job = (
        "INSERT INTO job SELECT (jsonb_populate_record(j, jsonb_build_object('id', CAST(:new AS text),"
        " 'idempotency_key', CAST(:new AS text))"
        " || '{\"procrastinate_job_id\": null}')).* FROM job j JOIN validation_run r ON r.job_id = j.id WHERE r.id = :r"
    )
    values = {"id": "gen_random_uuid()", "job_id": "CAST(:new AS uuid)", **changes}
    chosen = ", ".join(values.get(n, n) for n in names)
    with transaction(factory) as session:
        new = str(uuid.uuid4())
        session.execute(text(job), {"new": new, "r": str(run_id)})
        session.execute(
            text(f"INSERT INTO validation_run ({', '.join(names)}) SELECT {chosen} FROM validation_run WHERE id = :r"),  # noqa: S608
            {"new": new, "r": str(run_id)},
        )


def test_false_statements_cannot_be_stored(lab: Lab, engine: Engine, finding: str) -> None:
    run_id = engine.target_result(finding)
    copy_run(lab.factory, run_id, {})  # the copy itself is accepted, so each refusal below has its own reason
    cases = [
        ({"broadcast": "true"}, "never_live"),
        ({"network": "'host'"}, "never_live"),
        ({"environment": "'ETHEREUM_MAINNET'"}, "environment"),
        ({"result": "'EXPLOITABLE'"}, "ck_validation_run_result"),
        ({"isolation": "'none'"}, "outcome_needs_evidence"),
        ({"isolation": "'appcontainer'"}, "ck_validation_run_owned_only"),
        ({"evidence_artifact_id": "NULL"}, "outcome_needs_evidence"),
        ({"framework_version": "NULL"}, "outcome_needs_evidence"),
        ({"image_digest": "NULL"}, "outcome_needs_evidence"),
        ({"scope_decision_id": "NULL"}, "ck_validation_run_subject"),
        ({"scope_result": "'OUT_OF_SCOPE'"}, "outcome_needs_evidence"),
        ({"scope_result": "'STALE'", "result": "'ERROR'"}, "fk_validation_run_scope"),  # another answer than stored
        ({"subject_kind": "'fixture'"}, "ck_validation_run_subject"),
        ({"validated_finding_id": "NULL"}, "ck_validation_run_subject"),
        ({"test_origin": "'ai_proposal'"}, "ck_validation_run_ai"),
        ({"finished_at": "NULL"}, "ck_validation_run_finished"),
    ]
    for changes, constraint in cases:
        with pytest.raises(IntegrityError, match=constraint):
            copy_run(lab.factory, run_id, changes)
    # a fixture without its hash: NULL must not slip through the check
    broken = {"subject_kind": "'fixture'", "fixture_id": "'x'", "snapshot_id": "NULL", "validated_finding_id": "NULL",
              "scope_decision_id": "NULL", "scope_result": "NULL", "test_origin": "'fixture'"}  # fmt: skip
    with pytest.raises(IntegrityError, match="ck_validation_run_subject"):
        copy_run(lab.factory, run_id, broken)


def test_a_finding_can_only_carry_the_result_of_its_own_run(lab: Lab, engine: Engine, finding: str) -> None:
    run_id = engine.target_result(finding)
    other = lab.one("delegatecall")["id"]
    attempts = [
        ("UPDATE finding SET validation_state = 'REPRODUCED_LOCALLY' WHERE id = :f", other),
        ("UPDATE finding SET validation_state = 'REPRODUCED_LOCALLY', validation_run_id = :r WHERE id = :f", other),
        ("UPDATE finding SET validation_state = 'NOT_REPRODUCED' WHERE id = :f", finding),
        ("UPDATE finding SET validation_run_id = NULL WHERE id = :f", finding),
    ]
    for statement, finding_id in attempts:
        with pytest.raises(IntegrityError), transaction(lab.factory) as session:
            session.execute(text(statement), {"f": finding_id, **({"r": run_id} if ":r" in statement else {})})


def test_decisions_and_finished_runs_are_unchangeable(lab: Lab, engine: Engine, finding: str) -> None:
    run_id = engine.target_result(finding)
    statements = [
        "UPDATE validation_run SET result = 'NOT_REPRODUCED' WHERE id = :r",
        "UPDATE validation_run SET result_reason = 'x' WHERE id = :r",
        "DELETE FROM validation_run WHERE id = :r",
        "UPDATE scope_decision SET result = 'IN_SCOPE'",
        "DELETE FROM scope_decision",
        "TRUNCATE scope_decision CASCADE",
    ]
    for statement in statements:
        params = {"r": run_id} if ":r" in statement else {}
        with pytest.raises(DBAPIError, match="rejected"), transaction(lab.factory) as session:
            session.execute(text(statement), params)


def test_the_engine_finds_no_run_for_a_foreign_job(lab: Lab, settings: Settings) -> None:
    with pytest.raises(SentinelError, match="no validation run"):
        Engine(lab.factory, settings, lab.user.username).run(uuid.uuid4(), ScriptedRunner())
