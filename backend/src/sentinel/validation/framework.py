"""Test framework adapter (ADR-003, ADR-041). Foundry is the only implementation.

``TestFramework`` is the narrow interface: fixed commands, a version check and a strict parser. Commands are constants;
no text from a user, a model or a file ever becomes an argument.

The output format was read from the published source of Foundry 1.10.1 and confirmed with real runs of the owned
demonstration contracts in the isolated runner (ADR-045); a recorded output of each kind is a test file.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Protocol

from sentinel.analysis.adapters import clean
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.sandbox.argv import ArgvProfile
from sentinel.sandbox.runner import SandboxResult
from sentinel.validation.project import CLAIM_MARKER, TEST_CONTRACT, TEST_PATH, TESTS


@dataclass(frozen=True)
class Command:
    argv: tuple[str, ...]
    profile: ArgvProfile


@dataclass(frozen=True)
class TestCase:
    __test__ = False  # not a pytest class

    name: str
    status: str  # Success | Failure | Skipped
    reason: str
    logs: list[str] = field(default_factory=list)


class TestFramework(Protocol):
    name: str
    component_id: str
    pinned_version: str
    version_command: Command
    test_command: Command

    def check_version(self, output: bytes) -> str:
        """The version the tool reports; raises if it is not the pinned release."""
        ...

    def parse(self, output: bytes) -> list[TestCase]:
        """Every reported test of the one expected suite; raises on anything else."""
        ...


def _exact(*argv: str) -> Command:
    return Command(argv, ArgvProfile.exact("validate", argv))


class Foundry:
    name = "foundry"
    component_id = "tool:foundry"
    pinned_version = "1.10.1"
    version_command = _exact("forge", "--version")
    test_command = _exact(
        "forge", "test", "--root", "/input", "--offline", "--json",
        "--match-path", TEST_PATH, "--match-contract", TEST_CONTRACT,
    )  # fmt: skip

    def check_version(self, output: bytes) -> str:
        match = re.search(r"\bVersion:\s*([0-9][\w.+-]{0,60})", output[:4096].decode("utf-8", "replace"))
        if match is None:
            raise SentinelError(ErrorClass.TOOL_UNAVAILABLE, "forge did not report a version")
        if match[1] not in (self.pinned_version, f"{self.pinned_version}-stable"):
            raise SentinelError(
                ErrorClass.TOOL_UNAVAILABLE, f"forge {match[1]} is installed; only {self.pinned_version} is approved"
            )
        return match[1]

    def parse(self, output: bytes) -> list[TestCase]:
        def bad(what: str) -> SentinelError:
            return SentinelError(ErrorClass.INVALID_RESPONSE, f"forge output is not usable: {what}")

        try:
            document = json.loads(output)
        except (ValueError, RecursionError):
            raise bad("not JSON (the project may not have compiled)") from None
        suite = f"{TEST_PATH}:{TEST_CONTRACT}"
        if not isinstance(document, dict) or set(document) != {suite}:
            raise bad(f"expected exactly the suite {suite}")
        results = document[suite].get("test_results") if isinstance(document[suite], dict) else None
        if not isinstance(results, dict) or not results:
            raise bad("no test results")
        cases = []
        for name, result in results.items():
            status = result.get("status") if isinstance(result, dict) else None
            if status not in ("Success", "Failure", "Skipped"):
                raise bad("a test has no known status")
            logs = result.get("decoded_logs")
            cases.append(
                TestCase(
                    clean(name, 200), status, clean(result.get("reason"), 500),
                    [clean(line, 500) for line in logs[:50]] if isinstance(logs, list) else [],
                )
            )  # fmt: skip
        return cases


FOUNDRY = Foundry()


@dataclass(frozen=True)
class Verdict:
    result: str
    reason: str


def stopped(result: SandboxResult) -> Verdict | None:
    """Why a finished container run cannot be used at all, if so. Isolation is checked before anything it printed."""
    if not result.network_isolated:
        return Verdict("ERROR", "the runner could not confirm that the environment had no network; result discarded")
    if not result.environment_removed:
        return Verdict("ERROR", "the runner could not confirm that the temporary environment was removed")
    if result.cancelled:
        return Verdict("CANCELLED", "cancelled while running; the environment was removed")
    if result.timed_out:
        return Verdict("TIMED_OUT", "the test exceeded its time limit and was stopped")
    if result.output_truncated:
        return Verdict("ERROR", "the test exceeded its output limit")
    return None


def interpret(cases: list[TestCase], exit_code: int | None) -> Verdict:
    """What the two tests say. A claim counts as not shown only if the test itself says so with the marker."""
    by_name: dict[str, Any] = {c.name: c for c in cases}
    failed = any(c.status == "Failure" for c in cases)
    if exit_code not in (0, 1) or failed != (exit_code == 1):
        return Verdict("ERROR", f"exit code {exit_code} does not fit the reported results")
    unexpected = sorted(set(by_name) - set(TESTS))
    if unexpected:
        if set(unexpected) <= {"setUp()", "constructor()"}:
            return Verdict("INCONCLUSIVE", f"the test could not be set up: {by_name[unexpected[0]].reason[:200]}")
        return Verdict("ERROR", f"unexpected test {unexpected[0][:100]}")
    if len(by_name) != len(TESTS):
        return Verdict("ERROR", "a required test did not run")
    preconditions, claim = (by_name[name] for name in TESTS)
    if preconditions.status != "Success":
        return Verdict("INCONCLUSIVE", f"the preconditions were not met: {preconditions.reason[:200] or 'no reason'}")
    if claim.status == "Success":
        return Verdict("REPRODUCED_LOCALLY", "the preconditions held and the claim was shown")
    if claim.status == "Failure" and claim.reason.removeprefix("revert: ") == CLAIM_MARKER:
        return Verdict("NOT_REPRODUCED", "the preconditions held and the claim was not shown")
    return Verdict("INCONCLUSIVE", f"the claim test ended for another reason: {claim.reason[:200] or claim.status}")
