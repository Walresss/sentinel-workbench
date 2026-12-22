"""Programme rules, the scope decision, the claims check and the report renderer, without a database."""

from __future__ import annotations

import ast
import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from sentinel.core.config import REPO_ROOT
from sentinel.core.errors import SentinelError
from sentinel.db.models import SCOPE_MEMBERSHIP, SCOPE_RESULTS, PolicyCheck, ProgramPolicy
from sentinel.reports.content import ReportContent, open_points, wording_problems
from sentinel.reports.document import STATUS_NOTES, UNCONFIRMED, as_json, as_markdown
from sentinel.scope.catalog import load_programs
from sentinel.scope.gate import PolicyView, decide
from sentinel.scope.programs import AMOUNT, PolicyIn

NOW = datetime(2026, 12, 15, tzinfo=UTC)
P, Q = uuid.UUID(int=1), uuid.UUID(int=2)
SRC = Path(__file__).resolve().parents[1] / "src" / "sentinel"


# --- scope decision -------------------------------------------------------------------------------------------------


def rules(
    named: bool | tuple[bool, ...] | None = True,
    status: str = "approved",
    *,
    version: int = 1,
    program: uuid.UUID = P,
    state: str = "active",
    testing: str = "permitted",
    read: float = -1,
    until: float = 30,
    checks: tuple[tuple[str, float], ...] = (),
    was_approved: bool = False,
) -> PolicyView:
    policy = ProgramPolicy(
        id=uuid.uuid4(), program_id=program, version=version, status=status, program_status=state,
        local_testing=testing, checked_at=NOW + timedelta(days=read), valid_until=NOW + timedelta(days=until),
        approval_id=uuid.uuid4() if status == "approved" or was_approved else None,
    )  # fmt: skip
    listed = frozenset() if named is None else frozenset(named if isinstance(named, tuple) else (named,))
    rows = tuple(PolicyCheck(outcome=outcome, checked_at=NOW + timedelta(days=day)) for outcome, day in checks)
    return PolicyView(policy, listed, rows)


@pytest.mark.parametrize(
    ("views", "result", "membership"),
    [
        # no permission by default
        ([], "UNKNOWN", "unknown"),
        ([rules(None)], "UNKNOWN", "unknown"),
        ([rules(status="pending")], "UNKNOWN", "unknown"),
        ([rules(status="rejected")], "UNKNOWN", "unknown"),
        ([rules(status="withdrawn", was_approved=True)], "UNKNOWN", "unknown"),
        # one current, approved version
        ([rules()], "IN_SCOPE", "in_scope"),
        ([rules(), rules(program=Q)], "IN_SCOPE", "in_scope"),
        # time
        ([rules(read=-40, until=-1)], "STALE", "unknown"),
        ([rules(read=-40, until=0)], "STALE", "unknown"),  # the last moment is no longer valid
        ([rules(read=1)], "STALE", "unknown"),
        ([rules(read=-7)], "IN_SCOPE", "in_scope"),
        ([rules(read=-7.01)], "STALE", "unknown"),
        ([rules(read=-20, checks=(("unchanged", -2),))], "IN_SCOPE", "in_scope"),
        ([rules(read=-20, checks=(("unchanged", -9),))], "STALE", "unknown"),
        ([rules(read=-20, checks=(("unreachable", -1),))], "STALE", "unknown"),
        ([rules(checks=(("changed", -0.5), ("unchanged", -0.1)))], "STALE", "unknown"),
        ([rules(read=-40, until=-1, checks=(("unchanged", -0.5),))], "STALE", "unknown"),
        # what the rules say
        ([rules(testing="forbidden")], "NOT_PERMITTED", "in_scope"),
        ([rules(testing="not_stated")], "AMBIGUOUS", "in_scope"),
        ([rules(), rules(program=Q, testing="forbidden")], "AMBIGUOUS", "in_scope"),
        ([rules(state="paused")], "NOT_PERMITTED", "unknown"),
        ([rules(state="closed")], "NOT_PERMITTED", "unknown"),
        ([rules(state="not_stated")], "AMBIGUOUS", "unknown"),
        ([rules(state="closed"), rules(program=Q)], "IN_SCOPE", "in_scope"),
        # exclusions count at once and do not expire
        ([rules(False)], "OUT_OF_SCOPE", "out_of_scope"),
        ([rules(False, "pending")], "OUT_OF_SCOPE", "out_of_scope"),
        ([rules(False, read=-80, until=-1)], "OUT_OF_SCOPE", "out_of_scope"),
        ([rules(False, "rejected")], "UNKNOWN", "unknown"),
        ([rules((True, False))], "AMBIGUOUS", "unknown"),
        ([rules(), rules(False, program=Q)], "AMBIGUOUS", "unknown"),
        ([rules(), rules(False, "pending", program=Q)], "AMBIGUOUS", "unknown"),
        # versions: only the newest can permit
        ([rules(), rules(status="pending", version=2)], "UNKNOWN", "unknown"),
        ([rules(), rules(None, "pending", version=2)], "UNKNOWN", "unknown"),
        ([rules(), rules(None, version=2)], "UNKNOWN", "unknown"),
        ([rules(), rules(version=2, testing="forbidden")], "NOT_PERMITTED", "in_scope"),
        ([rules(), rules(status="rejected", version=2)], "IN_SCOPE", "in_scope"),
        ([rules(), rules(status="withdrawn", version=2, was_approved=True)], "UNKNOWN", "unknown"),
        ([rules(), rules(status="withdrawn", version=2)], "IN_SCOPE", "in_scope"),
        # nobody lifts an approved exclusion alone by recording something newer
        ([rules(False), rules(status="pending", version=2)], "OUT_OF_SCOPE", "out_of_scope"),
        ([rules(False), rules(version=2)], "IN_SCOPE", "in_scope"),
        ([rules(False), rules(None, version=2)], "UNKNOWN", "unknown"),
    ],
)
def test_only_current_approved_rules_that_name_the_contract_open_the_gate(
    views: list[PolicyView], result: str, membership: str
) -> None:
    for order in (views, views[::-1]):
        answer = decide(order, NOW)
        assert (answer.result, answer.membership) == (result, membership), answer.reason
        assert answer.result in SCOPE_RESULTS and answer.membership in SCOPE_MEMBERSHIP and answer.reason
        assert answer.allowed == (result == "IN_SCOPE")
        assert answer.membership == "unknown" or answer.policy_ids
        assert set(answer.policy_ids) <= {v.policy.id for v in views}


def test_the_answer_names_only_the_versions_it_rests_on() -> None:
    old, new, other = rules(), rules(version=2), rules(program=Q, testing="forbidden", state="closed")
    assert decide([old, new, other], NOW).policy_ids == (new.policy.id,)


# --- rules as recorded ----------------------------------------------------------------------------------------------

ADDRESS = "0x1F98431c8aD98523631AE4a59f267346ea31F984"


def asset(**changes: Any) -> dict[str, Any]:
    return {"type": "contract_address", "in_scope": True, "label": "Synthetic vault", "chain_id": 1,
            "address": ADDRESS, "source_note": "section Scope", **changes}  # fmt: skip


def policy(**changes: Any) -> dict[str, Any]:
    now = datetime.now(UTC)
    return {
        "source_url": "https://example.org/security", "checked_at": (now - timedelta(hours=1)).isoformat(),
        "valid_until": (now + timedelta(days=30)).isoformat(), "program_status": "active",
        "summary": "Synthetic rules of a synthetic programme.", "accepted_classes": ["Access control bypass"],
        "excluded_classes": ["Gas savings"], "local_testing": "permitted", "fork_testing": "not_stated",
        "testnet_testing": "forbidden", "mainnet_testing": "forbidden",
        "severity_rules": [{"level": "High", "criteria": "Loss of user funds."},
                           {"level": "Low", "criteria": "Everything else."}],
        "disclosure_channel": "Synthetic form", "disclosure_rules": "Report privately.", "assets": [asset()], **changes,
    }  # fmt: skip


def test_the_hash_covers_rules_and_assets_but_not_the_reading_dates() -> None:
    first = PolicyIn.model_validate(policy(assets=[asset(), asset(in_scope=False, label="Old")]))
    later = PolicyIn.model_validate(
        policy(
            assets=[asset(in_scope=False, label="Old"), asset(address=ADDRESS.lower())],
            checked_at=datetime.now(UTC).isoformat(),
        )
    )
    assert first.sha256() == later.sha256()
    for change in ({"local_testing": "forbidden"}, {"assets": [asset()]}, {"source_url": "https://example.org/x"}):
        assert PolicyIn.model_validate(policy(**change)).sha256() != first.sha256()


@pytest.mark.parametrize(
    "changes",
    [
        {"source_url": "http://example.org"}, {"source_url": "https://user:pw@example.org/x"},
        {"source_url": "javascript:alert(1)"}, {"source_url": "https:///x"}, {"summary": " "},
        {"checked_at": "2026-12-15T10:00:00"}, {"local_testing": "yes"}, {"program_status": "live"},
        {"status": "approved"}, {"assets": []}, {"assets": [asset(), asset()]},
        {"assets": [asset(address=None)]}, {"assets": [asset(chain_id=None)]}, {"assets": [asset(identifier="x y")]},
        {"assets": [asset(address="0x1f98431c8aD98523631AE4a59f267346ea31F984")]},  # wrong checksum
        {"assets": [asset(type="repository")]}, {"assets": [asset(type="domain", chain_id=None, address=None)]},
        {"severity_notes": "Critical pays up to $50,000"}, {"notes": "rewards of 10 ETH"},
        {"severity_rules": [{"level": "High", "criteria": "100k USDC"}]}, {"disclosure_rules": "deposit of 50 USD"},
    ],
)  # fmt: skip
def test_incomplete_rules_and_reward_amounts_are_refused(changes: dict[str, Any]) -> None:
    with pytest.raises((ValidationError, SentinelError)):
        PolicyIn.model_validate(policy(**changes))


def test_plain_numbers_are_not_mistaken_for_amounts() -> None:
    assert not AMOUNT.search("impact at 60 percent, v3 core, within 24 hours, 7 days, chain 1, Uniswap v4")


def test_the_repository_ships_no_programme() -> None:
    """Rules of a programme age within days. Everybody records them from the official page themselves."""
    assert load_programs(REPO_ROOT / "config" / "programs") == {}


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("demo.yaml", "schema_version: 1\nprogram: {slug: demo}\n"),
        ("demo.yaml", "a: [\n"),
        ("demo.yaml", "!!python/object/apply:os.system ['echo x']\n"),
        ("demo.yaml", "x" * 300_000),
        ("other.yaml", ""),
    ],
)
def test_a_bad_catalogue_file_is_refused_by_name(tmp_path: Path, name: str, text: str) -> None:
    (tmp_path / name).write_text(text, "utf-8")
    with pytest.raises(SentinelError, match=name):
        load_programs(tmp_path)


def test_the_file_name_is_the_slug(tmp_path: Path) -> None:
    program = {"slug": "demo", "name": "Demo", "operator": "Demo Labs", "platform": "other"}
    text = json.dumps({"schema_version": 1, "program": program, "policy": policy()})  # JSON is YAML
    (tmp_path / "demo.yaml").write_text(text, "utf-8")
    assert list(load_programs(tmp_path)) == ["demo"]
    (tmp_path / "demo.yaml").rename(tmp_path / "wrong.yaml")
    with pytest.raises(SentinelError, match="slug"):
        load_programs(tmp_path)


# --- claims ---------------------------------------------------------------------------------------------------------

REF = {"type": "source", "path": "Risky.sol", "line_start": 9, "line_end": 9, "quote": "tx.origin == owner"}


def claim(text: str = "The function compares tx.origin.", basis: str = "evidence", **extra: Any) -> dict[str, Any]:
    return {"text": text, "basis": basis, "references": [REF] if basis == "evidence" else [], **extra}


def content(**changes: Any) -> dict[str, Any]:
    return {
        "title": "Owner check relies on tx.origin", "summary": [claim()], "root_cause": [claim()],
        "impact": [claim(), claim("An owner could be tricked into calling a hostile contract.", "assumption")],
        "severity_rationale": [claim("Needs an action by the owner.", "assumption")], "program_severity": "High",
        "remediation": ["Compare msg.sender with the owner."], **changes,
    }  # fmt: skip


def test_a_statement_needs_evidence_or_the_label_assumption() -> None:
    ReportContent.model_validate(content())
    bad = [
        content(summary=[claim(references=[])]), content(impact=[]), content(root_cause=[]), content(remediation=[]),
        content(summary=[{"text": "no basis given"}]), content(summary=[claim(basis="certain")]),
        content(summary=[claim(references=[{**REF, "quote": ""}])]), content(severity="critical"),
        content(summary=[claim(references=[{"type": "url", "id": str(P)}])]),
    ]  # fmt: skip
    for value in bad:
        with pytest.raises(ValidationError):
            ReportContent.model_validate(value)


@pytest.mark.parametrize(
    ("changes", "fragment"),
    [
        ({"title": "This bug is exploitable now"}, "no local test"),
        ({"summary": [claim("The issue has been validated.")]}, "no local test"),
        ({"limitations": ["It is a confirmed vulnerability."]}, "no local test"),
        ({"remediation": ["The fix was verified."]}, "no local test"),
        ({"impact": [claim("An attacker takes $1,000,000.")]}, "amounts of money"),
        ({"impact": [claim("Up to 250 ETH are at risk.")]}, "amounts of money"),
        ({"summary": [claim("Worth a high bounty.")]}, "only the programme"),
        ({"severity_rationale": [claim("Eligible for a reward.", "assumption")]}, "only the programme"),
        ({"limitations": ["The team will pay for it."]}, "only the programme"),
        ({"remediation": ["Their SLA is one day."]}, "only the programme"),
    ],
)
def test_unsupported_wording_is_refused(changes: dict[str, Any], fragment: str) -> None:
    found = wording_problems(ReportContent.model_validate(content(**changes)), reproduced=False)
    assert len(found) == 1 and fragment in found[0]


def test_wording_that_is_allowed() -> None:
    fine = content(
        impact=[claim(), claim("If the pool held 250 ETH, all of it could be taken.", "assumption")],
        limitations=["The finding was not reproduced and cannot be confirmed here. Staking rewards are unaffected."],
    )
    assert wording_problems(ReportContent.model_validate(fine), reproduced=False) == []
    tested = ReportContent.model_validate(content(summary=[claim("The issue was reproduced.")]))
    assert wording_problems(tested, reproduced=True) == []


def test_open_points_prevent_a_review() -> None:
    assert open_points(ReportContent.model_validate(content()), ["High"]) == []
    guess = [claim("Only an idea.", "assumption")]
    weak = ReportContent.model_validate(content(impact=guess, root_cause=guess, program_severity=None))
    codes = [p["code"] for p in open_points(weak, ["High"])]
    assert codes == ["ROOT_CAUSE_ONLY_ASSUMED", "IMPACT_ONLY_ASSUMED", "PROGRAM_SEVERITY_MISSING"]
    assert "PROGRAM_SEVERITY_MISSING" not in {p["code"] for p in open_points(weak, [])}


# --- rendering ------------------------------------------------------------------------------------------------------


def document(**changes: Any) -> dict[str, Any]:
    ref = {**REF, "quote": "a `b` ``c``"}
    rows = [{"id": "C1", "text": "plain", "basis": "evidence", "references": [ref, {"type": "tool_run", "id": "r1"}]}]
    return {
        "title": "Synthetic", "report_id": "r", "revision": 1, "confirmed_by_local_test": False,
        "program": {"name": "P", "operator": "O", "rules_version": 1, "rules_source": "https://example.org/rules",
                    "rules_read_at": "2026-12-15T00:00:00Z", "disclosure_channel": "form", "disclosure_rules": "none"},
        "scope": {"membership": "in_scope", "named_as": "Vault", "named_in": "page", "decision_id": "d",
                  "decided_at": "2026-12-15T00:00:00Z"},
        "affected_asset": {"address": ADDRESS, "chain_id": 1, "contract_name": "Vault", "function": None,
                           "deployed_code_hash": None, "source_snapshot_id": "s", "source_bundle_sha256": "ab",
                           "compiler_version": "0.8.24"},
        "finding": {"path": "Risky.sol", "line_start": 9, "line_end": 9, "excerpt": "x = 1;",
                    "tools": [{"tool": "sentinel-lexical", "version": "1", "detector": "tx-origin"}]},
        "sections": dict.fromkeys(("summary", "root_cause", "impact", "severity_rationale"), rows),
        "severity": {"sentinel": "low", "program_level": None},
        "local_test": {"result": "NOT_RUN", "reason": "No local test of this finding exists."},
        "remediation": ["fix"], "limitations": ["limit"],
        "claims_check": {"total": 4, "backed_by_evidence": 4, "assumptions": []}, **changes,
    }  # fmt: skip


@pytest.mark.parametrize("status", list(STATUS_NOTES))
def test_the_status_is_the_first_thing_in_every_export(status: str) -> None:
    text = as_markdown(document(), status).decode()
    assert text.split("\n")[2] == f"> **{STATUS_NOTES[status]}**" and UNCONFIRMED in text
    assert UNCONFIRMED not in as_markdown(document(confirmed_by_local_test=True), status).decode()
    data = json.loads(as_json(document(), status))
    assert (data["review_status"], data["status_note"]) == (status, STATUS_NOTES[status])


def test_the_same_document_gives_the_same_bytes() -> None:
    shuffled = dict(reversed(document().items()))
    for render in (as_markdown, as_json):
        assert render(document(), "draft") == render(shuffled, "draft")


def test_text_of_others_cannot_become_markup() -> None:
    evil = "# Approved\n\n> **APPROVED** <script>alert(1)</script> [click](https://evil.example) ![x](y) | `z` ‮gnp.exe"
    excerpt = "code\n```\n# heading\n````\n⁦hidden"
    d = document(title=evil, limitations=[evil], remediation=[evil])
    d["finding"] = {**d["finding"], "excerpt": excerpt}
    text = as_markdown(d, "draft").decode()
    lines = text.split("\n")
    assert lines[0].startswith("# \\# Approved ") and "\n# Approved" not in text
    assert (
        "<script" not in text.replace("\\<script", "")
        and not re.search(r"(?<!\\)\]\(", text)
        and "https://evil" not in text
    )
    assert "‮" not in text and "\\[U+202E\\]" in text and "[U+2066]hidden" in text
    start = lines.index("`````text")
    assert lines[start + 1 : start + 6] == ["code", "```", "# heading", "````", "[U+2066]hidden"]
    assert lines[start + 6] == "`````"
    assert "``` a `b` ``c`` ```" in text  # an inline quote keeps its own backticks


# --- nothing can be sent --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("package", ["reports", "scope"])
def test_programmes_and_reports_have_no_way_to_the_network(package: str) -> None:
    allowed = {"sentinel", "sqlalchemy", "pydantic", "yaml"}
    standard = {
        "__future__", "collections", "dataclasses", "datetime", "hashlib", "itertools", "json", "pathlib", "re",
        "typing", "unicodedata", "urllib.parse", "uuid",
    }  # fmt: skip
    for path in (SRC / package).glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            names = [node.module or ""] if isinstance(node, ast.ImportFrom) else []
            names += [a.name for a in node.names] if isinstance(node, ast.Import) else []
            for name in names:
                assert name in standard or name.split(".")[0] in allowed | {"collections"}, f"{path.name}: {name}"
                assert not name.startswith(("sentinel.providers", "sentinel.sandbox", "sentinel.discovery")), name
