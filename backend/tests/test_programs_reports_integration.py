"""Programmes, scope and report drafts on PostgreSQL through the API (ADR-042).

Programmes and their rules are synthetic. A reproduction comes from ``ScriptedRunner``, which executes nothing: these
tests show that the workflow depends on it, not that any contract was ever tested.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

from sentinel import cli
from sentinel.core.platform import IS_WINDOWS
from sentinel.db.models import ComplianceComponent
from sentinel.db.session import transaction
from sentinel.reports.document import STATUS_NOTES, UNCONFIRMED

from . import test_findings_integration as findings
from .conftest import TEST_PASSWORD, LoggedIn
from .test_findings_integration import Lab
from .test_unit_programs_reports import asset, claim, content, policy
from .test_validation_integration import actions, blocked_by, rows
from .validation_support import TEST_SOURCE, Engine

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not IS_WINDOWS, reason="the built-in scanner's limited process uses Windows Job Objects"),
]
ready, lab = findings.ready, findings.lab
Login = Callable[[str], LoggedIn]
REASON: dict[str, Any] = {"reason": "compared with the official page"}


@pytest.fixture
def finding(lab: Lab) -> str:
    lab.version({"Risky.sol": findings.RISKY})
    return str(lab.one("tx-origin")["id"])


@pytest.fixture
def engine(lab: Lab) -> Engine:
    return Engine(lab.factory, lab.settings, lab.user.username)


def address_of(lab: Lab) -> str:
    contract = lab.user.client.get(f"/api/v1/contracts/{lab.contract_id}").json()
    return str(contract.get("address") or contract["contract"]["address"])


def make_program(user: LoggedIn) -> str:
    slug = f"synthetic-{uuid.uuid4().hex[:10]}"
    body = {"slug": slug, "name": "Synthetic programme", "operator": "Synthetic Labs", "platform": "self_hosted"}
    response = user.post("/api/v1/programs", json=body)
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


def add_version(user: LoggedIn, program_id: str, lab: Lab, **changes: Any) -> dict[str, Any]:
    body = policy(assets=[asset(address=address_of(lab))], **changes) if "assets" not in changes else policy(**changes)
    response = user.post(f"/api/v1/programs/{program_id}/policies", json=body)
    assert response.status_code == 201, response.text
    return dict(response.json())


def decide(user: LoggedIn, policy_id: str, decision: str = "approved") -> Any:
    return user.post(f"/api/v1/program-policies/{policy_id}/decision", json={"decision": decision, **REASON})


def scope(lab: Lab) -> tuple[str, str]:
    answer = lab.user.client.get(f"/api/v1/contracts/{lab.contract_id}/scope").json()
    assert answer["local_testing_allowed"] == (answer["result"] == "IN_SCOPE")
    return answer["result"], answer["membership"]


def approved_program(lab: Lab, login: Login, **changes: Any) -> tuple[str, str]:
    """(programme, policy) recorded by the analyst of the laboratory and approved by a lead."""
    author = lab.user
    program_id = make_program(author)
    policy_id = add_version(author, program_id, lab, **changes)["policy"]["id"]
    assert decide(login("lead"), policy_id).status_code == 200
    lab.user = relogin(author)
    return program_id, policy_id


def relogin(user: LoggedIn) -> LoggedIn:
    """The test client holds one session; take it back for an earlier user."""
    user.client.cookies.clear()
    body = {"username": user.username, "password": TEST_PASSWORD}
    response = user.client.post("/api/v1/auth/login", json=body)
    assert response.status_code == 200
    return LoggedIn(user.client, user.username, response.json()["csrf_token"])


# --- programmes and versions ----------------------------------------------------------------------------------------


def test_rules_permit_nothing_until_a_second_person_who_is_a_lead_approves(
    lab: Lab, finding: str, login: Login
) -> None:
    program_id = make_program(lab.user)
    made = add_version(lab.user, program_id, lab)
    policy_id = made["policy"]["id"]
    assert (made["policy"]["version"], made["policy"]["status"], made["changes"]) == (1, "pending", [])
    assert decide(lab.user, policy_id).status_code == 403  # an analyst cannot approve
    assert blocked_by(lab, finding) == "UNKNOWN"
    lab.user = login("lead")
    own = add_version(lab.user, make_program(lab.user), lab)["policy"]["id"]
    refused = decide(lab.user, own)
    assert refused.status_code == 403 and "separation of duties" in refused.json()["detail"]
    approved = decide(lab.user, policy_id).json()
    assert approved["status"] == "approved" and approved["approval_id"]
    assert decide(lab.user, policy_id, "rejected").status_code == 409
    assert scope(lab) == ("IN_SCOPE", "in_scope")
    assert "SCOPE_NOT_CONFIRMED" not in {g["code"] for g in lab.detail(finding)["evidence_gaps"]}
    assert actions(lab.factory, policy_id) == ["scope.recorded", "scope.approved"]
    url = f"/api/v1/program-policies/{policy_id}/withdrawal"
    assert lab.user.post(url, json={"reason": "wrong contract"}).json()["status"] == "withdrawn"
    assert lab.user.post(url, json={"reason": "again"}).status_code == 409
    assert blocked_by(lab, finding) == "UNKNOWN"


def test_a_prohibition_counts_at_once_and_only_another_lead_removes_it(lab: Lab, finding: str, login: Login) -> None:
    excluded = [asset(address=address_of(lab), in_scope=False)]
    program_id = make_program(lab.user)
    policy_id = add_version(lab.user, program_id, lab, assets=excluded)["policy"]["id"]
    assert blocked_by(lab, finding) == "OUT_OF_SCOPE"
    assert scope(lab) == ("OUT_OF_SCOPE", "out_of_scope")
    url = f"/api/v1/program-policies/{policy_id}/withdrawal"
    assert lab.user.post(url, json={"reason": "mistake"}).status_code == 403
    lab.user = login("lead")
    own = add_version(lab.user, program_id, lab, assets=excluded)["policy"]["id"]
    assert lab.user.post(url, json={"reason": "wrong contract"}).status_code == 200
    own_url = f"/api/v1/program-policies/{own}/withdrawal"
    assert lab.user.post(own_url, json={"reason": "my own"}).status_code == 403
    assert scope(lab) == ("OUT_OF_SCOPE", "out_of_scope")


def test_versions_keep_the_history_and_a_new_one_ends_the_permission(lab: Lab, finding: str, login: Login) -> None:
    program_id, first = approved_program(lab, login)
    assert scope(lab) == ("IN_SCOPE", "in_scope")
    other = asset(address="0x" + "11" * 20, label="Other vault")
    made = add_version(
        lab.user, program_id, lab, assets=[asset(address=address_of(lab)), other], testnet_testing="permitted"
    )
    assert made["policy"]["version"] == 2
    assert made["changes"] == [
        "changed: testnet_testing",
        "added: Other vault (1:0x1111111111111111111111111111111111111111) eligible",
    ]
    assert scope(lab)[0] == "UNKNOWN" and blocked_by(lab, finding) == "UNKNOWN"
    detail = lab.user.client.get(f"/api/v1/programs/{program_id}").json()
    assert [(p["policy"]["version"], p["policy"]["status"]) for p in detail["policies"]] == [
        (2, "pending"), (1, "approved"),
    ]  # fmt: skip
    evidence = lab.user.client.get(f"/api/v1/contracts/{lab.contract_id}/scope").json()["evidence"]
    assert [(e["policy_id"], e["listed_as"]) for e in evidence] == [
        (first, ["eligible"]), (made["policy"]["id"], ["eligible"]),
    ]  # fmt: skip
    assert decide(login("lead"), made["policy"]["id"]).status_code == 200
    assert scope(lab) == ("IN_SCOPE", "in_scope")


def test_a_recheck_keeps_rules_current_or_ends_them(lab: Lab, login: Login) -> None:
    now = datetime.now(UTC)
    _, policy_id = approved_program(lab, login, checked_at=(now - timedelta(days=6)).isoformat())
    url = f"/api/v1/program-policies/{policy_id}/checks"

    def check(outcome: str, at: datetime | None = None) -> Any:
        moment = (at or datetime.now(UTC)).isoformat()
        return lab.user.post(url, json={"outcome": outcome, "checked_at": moment, "note": "opened the page"})

    assert check("unchanged", now + timedelta(hours=1)).status_code == 422
    assert check("unchanged", now - timedelta(days=2)).status_code == 422  # only what was seen today
    assert check("maybe").status_code == 422
    assert check("unchanged").status_code == 201
    evidence = lab.user.client.get(f"/api/v1/contracts/{lab.contract_id}/scope").json()["evidence"]
    assert datetime.fromisoformat(evidence[0]["last_checked_at"]) > now - timedelta(minutes=1)
    assert scope(lab) == ("IN_SCOPE", "in_scope")
    assert check("changed").status_code == 201
    assert scope(lab) == ("STALE", "unknown")
    assert check("unchanged").status_code == 201
    assert scope(lab) == ("STALE", "unknown")  # a changed page needs a new version
    assert actions(lab.factory, policy_id)[-3:] == ["scope.rechecked"] * 3


@pytest.mark.parametrize(
    "changes",
    [
        {"checked_at": (datetime.now(UTC) + timedelta(days=1)).isoformat()},
        {"checked_at": (datetime.now(UTC) - timedelta(days=8)).isoformat()},
        {"valid_until": (datetime.now(UTC) - timedelta(minutes=1)).isoformat()},
        {"valid_until": (datetime.now(UTC) + timedelta(days=95)).isoformat()},
        {"assets": [asset(chain_id=987654321)]},
        {"notes": "pays $5,000"},
    ],
)
def test_rules_must_be_recent_and_plausible(lab: Lab, changes: dict[str, Any]) -> None:
    program_id = make_program(lab.user)
    body = policy(**changes)
    assert lab.user.post(f"/api/v1/programs/{program_id}/policies", json=body).status_code == 422
    assert lab.user.client.get(f"/api/v1/programs/{program_id}").json()["policies"] == []


def test_another_chain_or_address_never_matches(lab: Lab, login: Login) -> None:
    address = address_of(lab)
    approved_program(
        lab,
        login,
        assets=[
            asset(address=address, chain_id=11155111),
            asset(type="repository", chain_id=None, address=None, identifier=f"https://example.org/{address}"),
        ],
    )
    assert scope(lab) == ("UNKNOWN", "unknown")


@pytest.mark.parametrize(("here", "expected"), [(True, "IN_SCOPE"), (False, "OUT_OF_SCOPE")])
def test_the_same_address_on_two_chains_is_two_assets(lab: Lab, login: Login, here: bool, expected: str) -> None:
    address = address_of(lab)
    approved_program(
        lab,
        login,
        assets=[asset(address=address, in_scope=here), asset(address=address, chain_id=11155111, in_scope=not here)],
    )
    assert scope(lab)[0] == expected


def test_viewers_only_read(lab: Lab, login: Login) -> None:
    program_id, policy_id = approved_program(lab, login)
    viewer = login("viewer")
    body = {"slug": "viewer-program", "name": "Nope", "operator": "Nope", "platform": "other"}
    assert viewer.post("/api/v1/programs", json=body).status_code == 403
    assert viewer.post(f"/api/v1/programs/{program_id}/policies", json=policy()).status_code == 403
    assert decide(viewer, policy_id).status_code == 403
    assert viewer.post("/api/v1/reports", json={}).status_code == 403
    assert viewer.client.get("/api/v1/programs").status_code == 200
    assert viewer.client.get(f"/api/v1/programs/{program_id}").status_code == 200
    assert viewer.client.get(f"/api/v1/programs/{uuid.uuid4()}").status_code == 404


def test_the_database_keeps_rules_as_they_were_read(lab: Lab, login: Login) -> None:
    program_id = make_program(lab.user)
    policy_id = add_version(lab.user, program_id, lab)["policy"]["id"]
    for statement in (
        "UPDATE program_policy SET valid_until = valid_until + interval '1 day' WHERE id = :p",
        "UPDATE program_policy SET local_testing = 'permitted', summary = 'x' WHERE id = :p",
        "DELETE FROM program_policy WHERE id = :p",
        "UPDATE program_asset SET in_scope = true WHERE policy_id = :p",
        "DELETE FROM program_asset WHERE policy_id = :p",
        "INSERT INTO program_asset (id, policy_id, asset_type, in_scope, label, identifier, source_note)"
        " VALUES (gen_random_uuid(), :p, 'other', true, 'later', 'later', 'later')",
        "TRUNCATE program_policy CASCADE",
        "UPDATE bounty_program SET name = 'x'",
    ):
        with pytest.raises(DBAPIError, match="rejected"), transaction(lab.factory) as session:
            session.execute(text(statement), {"p": policy_id} if ":p" in statement else {})
    with pytest.raises(IntegrityError, match="decided_by_human"), transaction(lab.factory) as session:
        session.execute(text("UPDATE program_policy SET status = 'approved' WHERE id = :p"), {"p": policy_id})
    decision = (
        "INSERT INTO scope_decision (id, contract_id, stage, result, membership, reason, policy_ids, decided_at)"
        " VALUES (gen_random_uuid(), :c, 'report', :r, :m, 'x', '{}', now())"
    )
    for result, membership in (("IN_SCOPE", "unknown"), ("IN_SCOPE", "in_scope"), ("UNKNOWN", "maybe")):
        with pytest.raises(IntegrityError), transaction(lab.factory) as session:
            session.execute(text(decision), {"c": lab.contract_id, "r": result, "m": membership})


def test_the_catalogue_is_imported_as_pending(
    lab: Lab, login: Login, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    slug = f"demo-{uuid.uuid4().hex[:8]}"
    entry = {
        "schema_version": 1, "policy": policy(assets=[asset(address=address_of(lab))]),
        "program": {"slug": slug, "name": "Demo", "operator": "Demo Labs", "platform": "other"},
    }  # fmt: skip
    file = tmp_path / f"{slug}.yaml"
    file.write_text(json.dumps(entry), "utf-8")
    monkeypatch.setattr(cli, "get_settings", lambda: lab.settings.model_copy(update={"programs_dir": tmp_path}))
    command = ["program-import", "--program", slug, "--username", lab.user.username]
    assert cli.main(command) == 0
    out = capsys.readouterr().out
    assert "version 1 recorded, status pending" in out and "It permits nothing" in out
    assert scope(lab) == ("UNKNOWN", "unknown")
    assert cli.main(command) == 0 and "version 1 already stored" in capsys.readouterr().out
    entry["policy"]["summary"] = "The page says something else now."  # type: ignore[index]
    file.write_text(json.dumps(entry), "utf-8")
    assert cli.main(command) == 0 and "version 2 recorded" in capsys.readouterr().out
    assert cli.main(["programs-list"]) == 0
    assert f"{slug}: Demo (other)" in (listed := capsys.readouterr().out) and "version 2 pending" in listed
    assert cli.main(["program-import", "--program", "nope", "--username", lab.user.username]) == 1
    assert cli.main(["program-import", "--program", slug, "--username", login("viewer").username]) == 1
    entry["policy"]["checked_at"] = (datetime.now(UTC) - timedelta(days=9)).isoformat()  # type: ignore[index]
    entry["policy"]["summary"] = "Read too long ago to be recorded."  # type: ignore[index]
    file.write_text(json.dumps(entry), "utf-8")
    capsys.readouterr()
    assert cli.main(command) == 1 and "official source was read" in capsys.readouterr().err


# --- report drafts --------------------------------------------------------------------------------------------------


def draft(lab: Lab, program_id: str, finding: str, **changes: Any) -> Any:
    body = {"program_id": program_id, "finding_id": finding, "content": content(**changes)}
    return lab.user.post("/api/v1/reports", json=body)


def export(user: LoggedIn, report_id: str, fmt: str) -> tuple[dict[str, Any], bytes]:
    made = user.post(f"/api/v1/reports/{report_id}/exports", json={"format": fmt})
    assert made.status_code == 201, made.text
    response = user.client.get(f"/api/v1/report-exports/{made.json()['id']}")
    assert response.status_code == 200 and "attachment" in response.headers["content-disposition"]
    assert response.headers["x-content-type-options"] == "nosniff"
    return dict(made.json()), response.content


def test_no_report_without_current_approved_scope(lab: Lab, finding: str, login: Login) -> None:
    program_id = make_program(lab.user)
    refused = draft(lab, program_id, finding)
    assert refused.status_code == 403 and "unknown: no programme rules" in refused.json()["detail"]
    policy_id = add_version(lab.user, program_id, lab)["policy"]["id"]
    assert draft(lab, program_id, finding).status_code == 403  # pending
    assert actions(lab.factory, finding).count("report.scope_blocked") == 2
    other, _ = approved_program(lab, login)
    assert draft(lab, program_id, finding).status_code == 403  # the rules of another programme do not help
    assert draft(lab, other, finding).status_code == 201
    author = lab.user
    assert decide(login("lead"), policy_id).status_code == 200
    lab.user = relogin(author)
    made = draft(lab, program_id, finding)
    assert made.status_code == 201, made.text
    stored = rows(
        lab.factory,
        "SELECT d.stage, d.membership, d.program_id::text FROM report_revision r"
        " JOIN scope_decision d ON d.id = r.scope_decision_id WHERE r.report_id = :r",
        r=made.json()["report"]["id"],
    )
    assert stored == [("report", "in_scope", program_id)]


def test_rules_that_became_stale_block_the_next_revision(lab: Lab, finding: str, login: Login) -> None:
    program_id, policy_id = approved_program(lab, login)
    report = draft(lab, program_id, finding).json()["report"]
    body = {"outcome": "changed", "checked_at": datetime.now(UTC).isoformat(), "note": "the page differs"}
    assert lab.user.post(f"/api/v1/program-policies/{policy_id}/checks", json=body).status_code == 201
    revision = {"expected_revision": 1, "content": content()}
    refused = lab.user.post(f"/api/v1/reports/{report['id']}/revisions", json=revision)
    assert refused.status_code == 403 and "read again" in refused.json()["detail"]


def test_an_unconfirmed_finding_gives_a_labelled_draft_that_nobody_can_review(
    lab: Lab, finding: str, login: Login
) -> None:
    """The situation on this host: no isolated tier, so no local test and no finished report."""
    program_id, _ = approved_program(lab, login)
    blocked = lab.user.post("/api/v1/validation-runs", json={
        "kind": "target", "finding_id": finding, "statement": "synthetic statement",
        "preconditions": ["synthetic precondition"], "test_source": TEST_SOURCE,
    }).json()  # fmt: skip
    assert blocked["result"] == "BLOCKED"
    made = draft(lab, program_id, finding)
    assert made.status_code == 201, made.text
    body = made.json()
    report, revision, document = body["report"], body["revisions"][0], body["document"]
    assert (report["status"], report["status_note"]) == ("draft", STATUS_NOTES["draft"])
    codes = {p["code"] for p in revision["problems"]}
    assert codes == {"NOT_REPRODUCED", "SEVERITY_UNRATED", "FINDING_NOT_REPORT_READY"}
    assert revision["ready"] is False and revision["validation_run_id"] is None
    assert document["confirmed_by_local_test"] is False and document["validation_state"] == "NOT_VALIDATED"
    assert document["local_test"]["result"] == "BLOCKED" and "SANDBOX_UNAVAILABLE" in document["local_test"]["reason"]
    assert document["local_test"]["proves"].startswith("Nothing")
    assert document["claims_check"] == {"assumptions": ["C4", "C5"], "backed_by_evidence": 3, "total": 5}
    assert any("has not been compared with the deployed bytecode" in x for x in document["limitations"])
    review = lab.user.post(f"/api/v1/reports/{report['id']}/review", json={"expected_revision": 1})
    assert review.status_code == 409 and "NOT_REPRODUCED" in review.json()["detail"]
    _, markdown = export(lab.user, report["id"], "markdown")
    text_out = markdown.decode()
    assert STATUS_NOTES["draft"] in text_out and UNCONFIRMED in text_out
    assert "Result: **BLOCKED**" in text_out and "`Risky.sol:9-9`" in text_out
    for statement in (
        "UPDATE report_draft SET status = 'in_review' WHERE id = :r",
        "UPDATE report_draft SET status = 'approved', approval_id = (SELECT id FROM approval LIMIT 1) WHERE id = :r",
        "DELETE FROM report_draft WHERE id = :r",
        "UPDATE report_revision SET ready = true WHERE report_id = :r",
        "DELETE FROM report_export WHERE report_id = :r",
    ):
        with pytest.raises(DBAPIError, match="rejected"), transaction(lab.factory) as session:
            session.execute(text(statement), {"r": report["id"]})


@pytest.mark.parametrize(
    ("changes", "fragment"),
    [
        ({"summary": [claim(references=[{"type": "source", "path": "Risky.sol", "line_start": 9, "line_end": 9,
                                         "quote": "selfdestruct"}])]}, "quote"),
        ({"summary": [claim(references=[{"type": "source", "path": "Other.sol", "line_start": 1, "line_end": 1,
                                         "quote": "abc"}])]}, "does not exist"),
        ({"impact": [claim(references=[{"type": "tool_run", "id": str(uuid.uuid4())}])]}, "does not exist"),
        ({"impact": [claim(references=[{"type": "validation_run", "id": str(uuid.uuid4())}])]}, "not a finished test"),
        ({"summary": [claim("The weakness is confirmed.")]}, "no local test"),
        ({"program_severity": "Catastrophic"}, "no level"),
    ],
)  # fmt: skip
def test_a_claim_without_real_evidence_is_refused(
    lab: Lab, finding: str, login: Login, changes: dict[str, Any], fragment: str
) -> None:
    program_id, _ = approved_program(lab, login)
    refused = draft(lab, program_id, finding, **changes)
    assert refused.status_code == 422 and fragment in refused.json()["detail"]
    assert lab.user.client.get("/api/v1/reports", params={"finding_id": finding}).json()["items"] == []


def test_the_test_of_another_finding_is_no_evidence(lab: Lab, finding: str, engine: Engine, login: Login) -> None:
    program_id, _ = approved_program(lab, login)
    items = lab.user.client.get("/api/v1/findings", params={"contract_id": lab.contract_id}).json()["items"]
    other = next(str(f["finding"]["id"]) for f in items if f["finding"]["id"] != finding)
    run_id = str(engine.target_result(other))
    cited = claim("The scripted test showed it.", references=[{"type": "validation_run", "id": run_id}])
    refused = draft(lab, program_id, finding, impact=[cited])
    assert refused.status_code == 422 and "not a finished test of this finding" in refused.json()["detail"]
    accepted = draft(lab, program_id, other, impact=[cited], summary=[cited], root_cause=[cited])
    assert accepted.status_code == 201, accepted.text


def test_exports_are_repeatable_redacted_and_follow_the_licence_policy(lab: Lab, finding: str, login: Login) -> None:
    program_id, _ = approved_program(lab, login)
    leaks = ["postgresql://user:hunter2@db/x", "https://rpc.example/?apikey=abcdef123456", tempfile.gettempdir()]
    report_id = draft(lab, program_id, finding, limitations=[f"Seen in a log: {x}" for x in leaks]).json()["report"][
        "id"
    ]
    for fmt in ("markdown", "json"):
        first, data = export(lab.user, report_id, fmt)
        second, again = export(lab.user, report_id, fmt)
        assert data == again and first["id"] != second["id"]
        assert first["sha256"] == hashlib.sha256(data).hexdigest()
        for secret in ("hunter2", "abcdef123456", tempfile.gettempdir(), str(Path.home()), lab.user.username):
            assert secret not in data.decode()
    document = json.loads(data)["report"]
    assert document["data_components"] == sorted(
        ["data:customer-supplied-source", "internal:finding-intelligence", "internal:lexical-analyzer"]
    )
    with transaction(lab.factory) as session:
        component = session.get(ComplianceComponent, "data:customer-supplied-source")
        assert component is not None
        before, component.purposes = component.purposes, {"export": "denied"}
    try:
        refused = lab.user.post(f"/api/v1/reports/{report_id}/exports", json={"format": "json"})
        assert refused.status_code == 403 and "PURPOSE_DENIED" in refused.json()["detail"]
    finally:
        with transaction(lab.factory) as session:
            component = session.get(ComplianceComponent, "data:customer-supplied-source")
            assert component is not None
            component.purposes = before


# --- review, approval, submission by a person -----------------------------------------------------------------------


@pytest.fixture
def complete(lab: Lab, finding: str, engine: Engine, login: Login) -> tuple[str, str, str]:
    """(programme, policy, finding): a report_ready finding whose reproduction is scripted, not real."""
    program_id, policy_id = approved_program(lab, login)
    engine.target_result(finding)
    for to in ("needs_review", "needs_validation"):
        assert lab.move(finding, to).status_code == 200
    assert lab.assess(finding, severity={"impact": "low", "likelihood": "low"}).status_code == 200
    for to in ("validated_in_test", "report_ready"):
        moved = lab.move(finding, to)
        assert moved.status_code == 200, moved.text
    return program_id, policy_id, finding


def step(user: LoggedIn, report_id: str, action: str, revision: int = 1, **body: Any) -> Any:
    return user.post(f"/api/v1/reports/{report_id}/{action}", json={"expected_revision": revision, **body})


def test_a_complete_report_needs_another_person_at_every_gate(
    lab: Lab, complete: tuple[str, str, str], login: Login
) -> None:
    program_id, _, finding = complete
    runs = lab.user.client.get("/api/v1/validation-runs", params={"finding_id": finding}).json()["items"]
    run_id = runs[0]["id"]
    tested = claim("The scripted test showed it.", references=[{"type": "validation_run", "id": run_id}])
    made = draft(lab, program_id, finding, impact=[tested]).json()
    report_id, author = made["report"]["id"], lab.user
    assert made["revisions"][0]["ready"] is True and made["revisions"][0]["problems"] == []
    assert made["document"]["confirmed_by_local_test"] is True
    assert draft(lab, program_id, finding).status_code == 409  # one open report per finding and programme
    assert step(author, report_id, "decision", decision="approved", **REASON).status_code == 403  # analyst
    assert step(author, report_id, "submission-authorizations", **REASON).status_code == 403
    lead = login("lead")
    assert step(lead, report_id, "decision", decision="approved", **REASON).status_code == 409  # not in review
    assert step(relogin(author), report_id, "review").json()["status"] == "in_review"
    lead = relogin(lead)
    assert step(lead, report_id, "decision", 2, decision="approved", **REASON).status_code == 409  # other revision
    assert step(lead, report_id, "submission-authorizations", **REASON).status_code == 409  # not approved yet
    approved = step(lead, report_id, "decision", decision="approved", **REASON).json()
    assert (approved["status"], approved["status_note"]) == ("approved", STATUS_NOTES["approved"])
    _, data = export(lead, report_id, "markdown")
    assert STATUS_NOTES["approved"] in data.decode() and UNCONFIRMED not in data.decode()

    permit = step(lead, report_id, "submission-authorizations", **REASON).json()
    assert (permit["channel"], permit["sent_at"], permit["sent_by"]) == ("Synthetic form", None, None)
    assert datetime.fromisoformat(permit["expires_at"]) <= datetime.now(UTC) + timedelta(hours=24)
    note = {"external_reference": "SYN-1"}
    url = f"/api/v1/report-submissions/{permit['id']}/note"
    noted = relogin(author).post(url, json=note).json()
    assert noted["external_reference"] == "SYN-1" and noted["sent_by"] and noted["sent_at"]
    lab.user = relogin(author)
    assert lab.user.post(url, json=note).status_code == 409
    revision = {"expected_revision": 1, "content": content()}
    assert lab.user.post(f"/api/v1/reports/{report_id}/revisions", json=revision).status_code == 409
    assert actions(lab.factory, report_id) == [
        "report.created", "report.review_requested", "report.approved", "report.exported",
        "report.submission_authorized", "report.submission_noted",
    ]  # fmt: skip
    with pytest.raises(DBAPIError, match="rejected"), transaction(lab.factory) as session:
        session.execute(
            text("UPDATE report_submission SET external_reference = 'x' WHERE id = :s"), {"s": permit["id"]}
        )


def test_a_lead_cannot_approve_what_they_wrote(lab: Lab, complete: tuple[str, str, str], login: Login) -> None:
    program_id, _, finding = complete
    report_id, author = draft(lab, program_id, finding).json()["report"]["id"], lab.user
    lead = login("lead")
    revision = {"expected_revision": 1, "content": content(title="Reworded by the lead")}
    assert lead.post(f"/api/v1/reports/{report_id}/revisions", json=revision).status_code == 201
    assert step(relogin(author), report_id, "review", 2).status_code == 200
    lead = relogin(lead)
    refused = step(lead, report_id, "decision", 2, decision="approved", **REASON)
    assert refused.status_code == 403 and "separation of duties" in refused.json()["detail"]
    other = login("lead")
    back = step(other, report_id, "decision", 2, decision="rejected", **REASON).json()
    assert (back["status"], back["approval_id"]) == ("draft", None)
    assert actions(lab.factory, report_id)[-1] == "report.rejected"


def test_an_approval_covers_one_text_and_one_state_of_the_facts(
    lab: Lab, complete: tuple[str, str, str], login: Login
) -> None:
    program_id, policy_id, finding = complete
    report_id, author = draft(lab, program_id, finding).json()["report"]["id"], lab.user
    assert step(author, report_id, "review").status_code == 200
    lead = login("lead")
    assert step(lead, report_id, "decision", decision="approved", **REASON).status_code == 200
    permit = step(lead, report_id, "submission-authorizations", **REASON).json()
    lab.user = relogin(author)
    revised = {"expected_revision": 1, "content": content(title="A different text")}
    changed = lab.user.post(f"/api/v1/reports/{report_id}/revisions", json=revised).json()
    assert (changed["report"]["status"], changed["report"]["approval_id"], changed["report"]["revision"]) == (
        "draft", None, 2,
    )  # fmt: skip
    note = {"external_reference": "SYN-2"}
    assert lab.user.post(f"/api/v1/report-submissions/{permit['id']}/note", json=note).status_code == 409
    with pytest.raises(DBAPIError, match="rejected"), transaction(lab.factory) as session:
        session.execute(
            text("UPDATE report_submission SET sent_at = now(), sent_by = (SELECT id FROM app_user LIMIT 1),"
                 " external_reference = 'x' WHERE id = :s"), {"s": permit["id"]},
        )  # fmt: skip
    assert step(lab.user, report_id, "review", 2).status_code == 200
    assert lab.move(finding, "needs_review").status_code == 200  # somebody doubts the finding again
    lead = relogin(lead)
    refused = step(lead, report_id, "decision", 2, decision="approved", **REASON)
    assert refused.status_code == 409 and "changed since" in refused.json()["detail"]
    assert lead.post(f"/api/v1/program-policies/{policy_id}/withdrawal", json=REASON).status_code == 200
    # the engine recorded a synthetic programme of its own; this one no longer permits anything
    refused = step(lead, report_id, "decision", 2, decision="approved", **REASON)
    assert refused.status_code == 403 and "unknown" in refused.json()["detail"]
    assert step(lead, report_id, "withdrawal", 2, reason="the programme changed").json()["status"] == "withdrawn"
    assert step(lead, report_id, "withdrawal", 2, reason="again").status_code == 409


def test_an_expired_permission_is_useless(lab: Lab, complete: tuple[str, str, str], login: Login) -> None:
    program_id, _, finding = complete
    report_id, author = draft(lab, program_id, finding).json()["report"]["id"], lab.user
    assert step(author, report_id, "review").status_code == 200
    lead = login("lead")
    assert step(lead, report_id, "decision", decision="approved", **REASON).status_code == 200
    with transaction(lab.factory) as session:  # a permission from two days ago
        permit = session.execute(
            text("INSERT INTO report_submission"
                 " (id, report_id, revision, channel, approval_id, authorized_at, expires_at)"
                 " SELECT gen_random_uuid(), id, revision, 'form', approval_id, now() - interval '2 days',"
                 " now() - interval '1 day' FROM report_draft WHERE id = :r RETURNING id"), {"r": report_id},
        ).scalar_one()  # fmt: skip
    expired = lead.post(f"/api/v1/report-submissions/{permit}/note", json={"external_reference": "SYN-3"})
    assert expired.status_code == 409 and "expired" in expired.json()["detail"]


def test_the_command_line_writes_one_new_file(
    lab: Lab, finding: str, login: Login, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    program_id, _ = approved_program(lab, login)
    report_id = draft(lab, program_id, finding).json()["report"]["id"]
    monkeypatch.setattr(cli, "get_settings", lambda: lab.settings)
    target = tmp_path / "report.md"
    command = ["report-export", "--id", report_id, "--output", str(target), "--username", lab.user.username]
    assert cli.main(command) == 0
    assert STATUS_NOTES["draft"] in capsys.readouterr().out and UNCONFIRMED in target.read_text("utf-8")
    assert target.read_bytes() == export(lab.user, report_id, "markdown")[1]
    assert cli.main(command) == 1  # an existing file is never overwritten
    assert "new file" in capsys.readouterr().err


def test_no_route_sends_a_report(lab: Lab) -> None:
    paths = lab.user.client.app.openapi()["paths"]  # type: ignore[attr-defined]
    ours = {p for p in paths if "report" in p}
    assert ours == {
        "/api/v1/reports", "/api/v1/reports/{report_id}", "/api/v1/reports/{report_id}/revisions",
        "/api/v1/reports/{report_id}/review", "/api/v1/reports/{report_id}/decision",
        "/api/v1/reports/{report_id}/withdrawal", "/api/v1/reports/{report_id}/exports",
        "/api/v1/report-exports/{export_id}", "/api/v1/reports/{report_id}/submission-authorizations",
        "/api/v1/report-submissions/{submission_id}/note",
    }  # fmt: skip
