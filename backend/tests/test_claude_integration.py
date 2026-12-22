"""Reviews of a whole source version (ADR-046): the program from the button to the stored proposal.

The HTTP answers of the model are scripted; no test calls the real API.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Iterator
from dataclasses import replace
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx2
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from sentinel.ai.claude import ClaudeProvider
from sentinel.ai.model import ModelResponse
from sentinel.ai.runner import MAX_CALLS_PER_TURN, Budget, ResearchResult, run_research
from sentinel.compliance.policy import UsageMode
from sentinel.core.config import Settings
from sentinel.core.errors import SentinelError
from sentinel.core.platform import IS_WINDOWS
from sentinel.db.session import transaction
from sentinel.jobs import executor
from sentinel.jobs.ai import SourceReviewInput, ai_source_review

from . import test_findings_integration as findings
from . import test_frontend_support_integration as support
from .conftest import LoggedIn, make_settings
from .test_findings_integration import CITED, PERSONAL, RISKY, Lab, ScriptedModel, call
from .test_unit_claude import CALL, KEY, THINKING, Api, reply

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not IS_WINDOWS, reason="credentials are encrypted by Windows and the scanner needs Job Objects"),
]
ready, lab, local_model = findings.ready, findings.lab, findings.local_model
folders, own_app = support.folders, support.own_app
MODEL = "model:anthropic-api"
MODE: UsageMode = "personal_non_commercial_research"
IDEA = {
    "title": "The owner check can be passed by another contract",
    "explanation": "drain compares tx.origin with the owner, so a contract that the owner calls can call drain.",
    "how_to_check": "Look for contracts the owner uses, and write a local test with an intermediate caller.",
    "references": [CITED],
}


def review(lab: Lab, model: Any, snapshot_id: uuid.UUID, **kw: Any) -> ResearchResult:
    return run_research(lab.factory, lab.store, lab.rules, model, None, "source_review", snapshot_id=snapshot_id,
                        job_id=lab.job(snapshot_id), usage_mode=MODE, **kw)  # fmt: skip


def stored(user: LoggedIn, snapshot_id: uuid.UUID) -> dict[str, Any]:
    return dict(user.client.get(f"/api/v1/snapshots/{snapshot_id}/ai").json())


def results(model: ScriptedModel, index: int = -1) -> list[Any]:
    return [r["result"] for r in json.loads(model.requests[index])[1][-1]["results"]]


# --- the review itself, with a scripted model ------------------------------------------------------------------------


def test_a_review_reads_everything_and_files_ideas_that_stay_ideas(lab: Lab, local_model: Any) -> None:
    snapshot_id = lab.version({"Risky.sol": RISKY, "lib/Math.sol": "library Math {}\n"})
    before = lab.findings()
    model = ScriptedModel(
        call("list_files"),
        call("get_source_excerpt", path="Risky.sol", line_start=1, line_end=400),
        call("list_findings"),
        call("get_finding", finding_id=before[0]["id"]),
        call("propose_hypothesis", **IDEA),
    )
    result = review(lab, model, snapshot_id)
    assert (result.status, result.proposals, result.passed) == ("COMPLETED", 1, 1)
    files = results(model, 1)[0]["untrusted_data"]
    assert {f["path"]: f["lines"] for f in files} == {"Risky.sol": len(RISKY.split("\n")), "lib/Math.sol": 2}
    assert "delegatecall" in results(model, 2)[0]["untrusted_data"]["text"]
    assert {f["rule"] for f in results(model, 3)[0]["untrusted_data"]} >= {"tx-origin", "delegatecall"}
    page = stored(lab.user, snapshot_id)
    (run,), (proposal,) = page["runs"], page["proposals"]
    assert (run["task"], run["turns"]) == ("source_review", 6)
    assert (proposal["finding_id"], proposal["verifier_status"]) == (None, "PASSED")
    assert lab.findings() == before  # nothing became a finding
    assert lab.user.client.get(f"/api/v1/ai/runs/{run['id']}/transcript").status_code == 200
    url = f"/api/v1/ai/outputs/{proposal['id']}/decision"
    assert lab.user.post(url, json={"decision": "accepted", "reason": "worth a look"}).status_code == 200


def test_the_model_hears_what_does_not_hold_and_can_correct_it(lab: Lab, local_model: Any) -> None:
    snapshot_id = lab.version({"Risky.sol": RISKY})
    invented = {**CITED, "quote": "selfdestruct(owner)"}
    elsewhere = lab.one("tx-origin")["id"]
    cases: list[tuple[dict[str, Any], str]] = [
        ({"references": [invented]}, "quote"),
        ({"references": [{"type": "finding", "id": elsewhere}]}, "no line of the source is cited"),
        ({"explanation": "This is exploitable by anyone."}, "evidence does not show"),
    ]
    model = ScriptedModel(
        *[call("propose_hypothesis", **{**IDEA, **changes}) for changes, _ in cases], call("propose_hypothesis", **IDEA)
    )
    result = review(lab, model, snapshot_id)
    assert (result.proposals, result.passed) == (4, 1)
    for n, (_, problem) in enumerate(cases, start=1):
        assert any(problem in p for p in results(model, n)[0]["problems"]), results(model, n)
    assert "problems" not in results(model, 4)[0]


def test_a_review_stays_inside_its_source_version(lab: Lab, local_model: Any) -> None:
    lab.version({"Risky.sol": RISKY})
    old = lab.one("tx-origin")["id"]
    snapshot_id = lab.version({"Risky.sol": "// v2\n" + RISKY})
    model = ScriptedModel(
        call("get_finding", finding_id=old),
        call("get_source_excerpt", path="../../.env", line_start=1, line_end=5),
        call("list_related_findings"),
        call("propose_hypothesis", **{**IDEA, "references": [CITED, {"type": "finding", "id": old}]}),
    )
    assert review(lab, model, snapshot_id).passed == 0
    assert "not found" in results(model, 1)[0]["error"]
    assert results(model, 2)[0]["untrusted_data"]["total_lines"] == 0
    assert "unknown tool" in results(model, 3)[0]["error"]


def test_every_tool_call_gets_an_answer(lab: Lab, local_model: Any) -> None:
    snapshot_id = lab.version({"Risky.sol": RISKY})
    many = ModelResponse("tool_use", tool_calls=[call("list_files").tool_calls[0]] * (MAX_CALLS_PER_TURN + 2))
    model = ScriptedModel(many)
    review(lab, model, snapshot_id)
    answers = results(model)
    assert len(answers) == MAX_CALLS_PER_TURN + 2
    assert ["error" in a for a in answers[-3:]] == [False, True, True]


def test_money_is_counted_and_limited(lab: Lab, local_model: Any) -> None:
    snapshot_id = lab.version({"Risky.sol": RISKY})

    def paid(name: str = "list_files", **arguments: Any) -> ModelResponse:
        return replace(call(name, **arguments), cost_usd=Decimal("0.40"))

    model = ScriptedModel(paid("propose_hypothesis", **IDEA), *[paid()] * 9)
    result = review(lab, model, snapshot_id, budget=Budget(turns=50, usd=Decimal(1)))
    assert (result.status, len(model.requests)) == ("BUDGET_EXHAUSTED", 3)  # 0.80 was still below the limit
    assert "$1" in result.reason and "$1.20" in result.reason
    assert result.passed == 1  # what was found before the limit is kept
    assert stored(lab.user, snapshot_id)["runs"][0]["cost_usd"] == pytest.approx(1.2)
    spent = lab.user.client.get("/api/v1/ai/status").json()["cost_today_usd"]
    assert spent >= 1.2
    model = ScriptedModel(paid())
    result = review(lab, model, snapshot_id, budget=Budget(usd=Decimal(9), daily_usd=Decimal("1.2")))
    assert (result.status, model.requests) == ("BUDGET_EXHAUSTED", []) and "daily limit" in result.reason


def test_what_was_spent_is_kept_when_a_later_turn_fails(lab: Lab, local_model: Any) -> None:
    snapshot_id = lab.version({"Risky.sol": RISKY})
    first = replace(call("list_files"), cost_usd=Decimal("0.25"))
    assert review(lab, ScriptedModel(first, RuntimeError("boom")), snapshot_id).status == "FAILED"
    assert stored(lab.user, snapshot_id)["runs"][0]["cost_usd"] == pytest.approx(0.25)


def test_the_database_keeps_task_and_subject_together(lab: Lab, local_model: Any) -> None:
    snapshot_id = lab.version({"Risky.sol": RISKY})
    run_id = review(lab, ScriptedModel(), snapshot_id).run_id
    with pytest.raises(IntegrityError, match="ck_ai_run_subject"), transaction(lab.factory) as session:
        session.execute(text("UPDATE ai_run SET task = 'finding_review' WHERE id = :r"), {"r": run_id})
    with pytest.raises(SentinelError, match="needs a source version"):
        run_research(lab.factory, lab.store, lab.rules, ScriptedModel(), None, "source_review",
                     job_id=lab.job(snapshot_id), usage_mode=MODE)  # fmt: skip


def test_a_second_click_does_not_pay_twice(lab: Lab, login: Callable[[str], LoggedIn]) -> None:
    snapshot_id = lab.version({"Risky.sol": RISKY})
    url = f"/api/v1/snapshots/{snapshot_id}/ai-review"
    first = lab.user.post(url, json={"sender_confirmed": True})
    assert first.status_code == 201 and first.json()["job_type"] == "ai.source_review"
    assert lab.user.post(url, json={"sender_confirmed": True}).status_code == 409
    with transaction(lab.factory) as session:
        session.execute(text("UPDATE job SET state = 'CANCELLED' WHERE id = :j"), {"j": first.json()["id"]})
    again = lab.user.post(url, json={"sender_confirmed": True})
    assert again.status_code == 201 and again.json()["id"] != first.json()["id"]
    assert lab.user.post(f"/api/v1/snapshots/{uuid.uuid4()}/ai-review", json={}).status_code == 404
    assert login("viewer").post(url, json={"sender_confirmed": True}).status_code == 403


# --- from the stored key to the stored proposal ----------------------------------------------------------------------


@pytest.fixture
def no_review(ready: sessionmaker[Session]) -> Iterator[None]:
    """The approval of this test must not reach another test."""
    yield
    with transaction(ready) as session:
        session.execute(text("DELETE FROM compliance_review WHERE component_id = :c"), {"c": MODEL})


def test_the_whole_way_with_the_key_of_the_operator(
    own_app: TestClient,
    folders: dict[str, Path],
    make_user: Callable[[str], str],
    ready: sessionmaker[Session],
    test_database: str,
    artifact_root: Path,
    no_review: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings: Settings = make_settings(test_database, artifact_root, secrets_dir=folders["secrets"])
    admin_name, analyst_name = make_user("admin"), make_user("analyst")

    def status() -> dict[str, Any]:
        return dict(own_app.get("/api/v1/ai/status").json())

    # 1. Nothing is accepted: no key can be stored and nothing is configured.
    admin = support.sign_in(own_app, admin_name)
    assert status()["configured"] is False and "operator_acknowledgement" in str(
        own_app.get("/api/v1/providers").json()
    )
    assert support.put_secret(admin, "anthropic", KEY).status_code == 409
    # 2. The operator accepts the terms; an address is not a key.
    body = {"review_type": "operator_acknowledgement", "reference": "TEST-REF-1", "valid_from": "2026-01-01"}
    assert admin.post(f"/api/v1/compliance/components/{MODEL}/reviews", json=body).status_code == 201
    assert status()["configured"] is False
    for wrong in ("https://api.anthropic.com/KEYKEY", "sk-ant-KEY KEY", "sk-ant-" + "KEYKEY" * 200):
        refused = support.put_secret(admin, "anthropic", wrong)
        assert refused.status_code == 422 and "KEYKEY" not in refused.text
    assert support.put_secret(admin, "anthropic", KEY).status_code == 200
    state = status()
    assert (state["configured"], state["provider_id"], state["model_id"]) == (True, "anthropic", "claude-opus-5-6")
    assert KEY not in json.dumps(state) + own_app.get("/api/v1/providers/settings").text
    monkeypatch.setenv("ANTHROPIC_CUSTOM_HEADERS", "authorization: Bearer other")
    assert status()["configured"] is False
    monkeypatch.delenv("ANTHROPIC_CUSTOM_HEADERS")

    # 3. The job, as the worker runs it.
    lab = Lab(ready, settings, support.sign_in(own_app, analyst_name))
    snapshot_id = lab.version({"Risky.sol": RISKY})
    propose = {"type": "tool_use", "id": "toolu_2", "name": "propose_hypothesis", "input": IDEA}
    api = Api(
        (200, reply(THINKING, CALL, stop="tool_use")),
        (200, reply(propose, stop="tool_use")),
        (200, reply({"type": "text", "text": "Every file was read."})),
    )
    defaults: Any = ClaudeProvider.__init__.__kwdefaults__
    monkeypatch.setitem(defaults, "transport", httpx2.MockTransport(api))
    monkeypatch.setattr(executor, "_runtime", SimpleNamespace(settings=settings))
    ctx: Any = SimpleNamespace(
        factory=ready, job_id=lab.job(snapshot_id), usage_mode=PERSONAL, should_abort=lambda: False
    )
    with pytest.raises(SentinelError, match="without confirmation"):  # an uploaded source nobody confirmed
        ai_source_review(ctx, SourceReviewInput(snapshot_id=snapshot_id))
    assert api.requests == []
    done = ai_source_review(ctx, SourceReviewInput(snapshot_id=snapshot_id, sender_confirmed=True))
    assert (done["status"], done["proposals"]) == ("COMPLETED", 1)
    assert api.body(1)["messages"][1]["content"] == [THINKING, CALL]
    runs = stored(lab.user, snapshot_id)["runs"]
    assert [r["status"] for r in runs] == ["COMPLETED", "BLOCKED_BY_POLICY"]
    assert (runs[0]["model_id"], runs[0]["cost_usd"]) == ("claude-opus-5-6", pytest.approx(0.054))
    transcript = lab.user.client.get(f"/api/v1/ai/runs/{runs[0]['id']}/transcript").text
    assert "Every file was read." in transcript and THINKING["signature"] not in transcript and KEY not in transcript
