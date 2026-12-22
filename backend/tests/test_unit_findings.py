"""Pure logic: code locations, rule table, triage order, claim and test-source filters (no database)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from sentinel.ai.model import NullModelProvider
from sentinel.ai.proposals import _CLAIMS
from sentinel.analysis.adapters import excerpt
from sentinel.analysis.lexical import RULE_CATEGORIES
from sentinel.core.config import REPO_ROOT
from sentinel.core.errors import SentinelError
from sentinel.db.models import FINDING_SEVERITIES, FINDING_STATUSES
from sentinel.findings.locate import Place, SourceIndex, digest, narrowest
from sentinel.findings.rules import FindingRules, load_finding_rules, normalized_confidence, prioritize
from sentinel.findings.service import TRANSITIONS
from sentinel.validation.project import TEST_FORBIDDEN

RULES_PATH = REPO_ROOT / "config" / "findings" / "triage.yaml"
RULES = load_finding_rules(RULES_PATH)

SOURCE = """\
pragma solidity ^0.8.20;
// contract Fake { function notReal() {
interface IFoo { function bar() external; }
contract Vault is Base(1) {
    string s = "} function inString() {";
    function(uint256) external callback;
    constructor() { owner = msg.sender; }
    modifier onlyOwner() {
        require(msg.sender == owner);
        _;
    }
    function run(function(uint256) external cb, address to) public {
        if (true) {
            to.call("");
        }
        to.call("");
        to.call("");
    }
    receive() external payable {}
}
function free(uint256 x) pure returns (uint256) {
    return x;
}
"""


def names(line: int) -> tuple[str | None, str | None]:
    place = SourceIndex(SOURCE).place(line, line)
    assert place is not None
    return place.contract, place.function


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (1, (None, None)),
        (2, (None, None)),  # a declaration inside a comment is not a declaration
        (5, ("Vault", None)),
        (6, ("Vault", None)),
        (7, ("Vault", "constructor")),
        (9, ("Vault", "onlyOwner")),
        (14, ("Vault", "run")),
        (19, ("Vault", "receive")),
        (22, (None, "free")),
    ],
)
def test_enclosing_contract_and_function(line: int, expected: tuple[str | None, str | None]) -> None:
    assert names(line) == expected


def test_identical_statements_are_told_apart_and_line_shifts_do_not_matter() -> None:
    index = SourceIndex(SOURCE)
    places = [index.place(n, n) for n in (14, 16, 17)]
    assert [p.occurrence for p in places if p] == [1, 2, 3]
    shifted = SourceIndex("// new header\n\n" + SOURCE.replace("        to.call", "  to.call"))
    assert [shifted.place(n + 2, n + 2) for n in (14, 16, 17)] == places


def test_places_outside_the_file_or_across_functions() -> None:
    index = SourceIndex(SOURCE)
    for start, end in ((0, 1), (3, 2), (1, 10_000)):
        assert index.place(start, end) is None
    across = index.place(9, 14)
    assert across is not None and (across.contract, across.function) == ("Vault", None)
    assert SourceIndex("x: uint256\n", solidity=False).place(1, 1) == Place(None, None, "x: uint256", 1)


@pytest.mark.parametrize("text", ["{" * 200_000, "}" * 200_000, "contract A {" * 20_000, "function f(" * 20_000])
def test_hostile_source_is_handled_in_linear_time(text: str) -> None:
    started = time.monotonic()
    SourceIndex(text).place(1, 1)
    assert time.monotonic() - started < 5


def test_narrowest_location_wins_and_hash_parts_cannot_be_shifted() -> None:
    wide, precise = {"path": "a", "line_start": 1, "line_end": 9}, {"path": "a", "line_start": 4, "line_end": 4}
    assert narrowest([wide, precise]) == precise and narrowest([]) is None
    assert digest("a", "bc") != digest("ab", "c") and digest("a", None) == digest("a", "")


def test_excerpt_counts_lines_like_the_tools_do() -> None:
    # A form feed or U+2028 inside a comment must not move the cited line.
    files = {"A.sol": "// x\f y \u2028 z\nline two\nline three"}
    assert excerpt(files, [{"path": "A.sol", "line_start": 2, "line_end": 2}]) == "line two"


# --- rule table ---------------------------------------------------------------------------------------------------


def test_every_built_in_rule_is_in_the_table_and_keeps_its_category() -> None:
    for detector, category in RULE_CATEGORIES.items():
        rule = RULES.rules[RULES.canonical("sentinel-lexical", detector)]
        assert rule.category == category
    assert RULES.canonical("slither", "low-level-calls") == "low-level-call"
    assert RULES.canonical("slither", "reentrancy-eth") == "slither:reentrancy-eth"


def test_severity_comes_from_the_rubric_matrix() -> None:
    assert RULES.severity("high", "high") == "critical"
    assert RULES.severity("medium", "low") == "low"
    assert {RULES.severity("none", level) for level in ("high", "medium", "low")} == {"informational"}
    used = {s for row in RULES.severity_rubric.matrix.values() for s in row.values()}
    assert used == set(FINDING_SEVERITIES) - {"unrated"}


def test_priority_is_the_explained_sum_of_its_reasons() -> None:
    result = prioritize(RULES, "tx-origin", {"tool_confidence_low", "new_in_version", "live_code"})
    assert result.points == sum(r["points"] for r in result.reasons) == 70
    assert result.band == "high" and all(r["why"] for r in result.reasons)
    low = prioritize(RULES, "floating-pragma", {"dependency_file", "old_version", "previously_dismissed"})
    assert (low.points, low.band) == (0, "low")  # clipped, never negative
    assert prioritize(RULES, "slither:new-check", set()).points == 50


def test_normalized_confidence() -> None:
    assert normalized_confidence(["low", "High"]) == "high"
    assert normalized_confidence(["Informational"]) == "unknown" == normalized_confidence([])


@pytest.mark.parametrize("broken", ["matrix", "factor", "detector"])
def test_an_inconsistent_rule_table_is_rejected(broken: str) -> None:
    table = yaml.safe_load(RULES_PATH.read_text("utf-8"))
    if broken == "matrix":
        del table["severity_rubric"]["matrix"]["low"]["low"]
    elif broken == "factor":
        del table["triage"]["factors"]["old_version"]
    else:
        table["rules"]["delegatecall"]["detectors"]["slither"] = "tx-origin"
    with pytest.raises(ValidationError):
        FindingRules.model_validate(table)


def test_state_machine_is_complete_and_validation_is_the_only_way_to_a_report() -> None:
    assert set(TRANSITIONS) == set(FINDING_STATUSES)
    assert {s for targets in TRANSITIONS.values() for s in targets} <= set(FINDING_STATUSES)
    assert [s for s, targets in TRANSITIONS.items() if "report_ready" in targets] == ["validated_in_test"]
    assert [s for s, targets in TRANSITIONS.items() if "validated_in_test" in targets] == ["needs_validation"]
    assert all("new" not in targets for targets in TRANSITIONS.values())


# --- AI filters ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "This is exploitable by anyone.",
        "I have verified the issue",
        "A confirmed vulnerability",
        "critical-severity bug",
        "The severity should be high",
        "An attacker could drain $5,000,000",
        "loses 300 ETH",
        "This is eligible for a reward",
    ],
)
def test_unsupported_claims_are_caught(text: str) -> None:
    assert _CLAIMS.search(text)


@pytest.mark.parametrize(
    "text", ["The check compares tx.origin with the owner.", "Which account calls this function in practice?"]
)
def test_neutral_text_passes(text: str) -> None:
    assert not _CLAIMS.search(text)


@pytest.mark.parametrize(
    "source",
    ["vm.ffi(cmd);", 'vm.createSelectFork("x");', 'string u = "https://a";', "vm.startBroadcast();",
     'vm.envUint("KEY");', 'vm.readFile("x");', "vm.rpcUrl(a);"],
)  # fmt: skip
def test_test_source_with_outside_access_is_refused(source: str) -> None:
    assert TEST_FORBIDDEN.search(source)
    assert not TEST_FORBIDDEN.search("vm.prank(attacker); vault.withdraw(1); assertEq(a, b);")


def test_the_null_provider_says_why_and_never_answers() -> None:
    provider = NullModelProvider("BLOCKED: nobody accepted the terms")
    assert provider.configured() == (False, "BLOCKED: nobody accepted the terms")
    with pytest.raises(SentinelError, match="no model provider"):
        provider.run_turn("", [], [])


def test_rule_file_is_the_configured_one() -> None:
    assert Path(REPO_ROOT / "config/findings/triage.yaml") == RULES_PATH and len(RULES.revision) == 16
