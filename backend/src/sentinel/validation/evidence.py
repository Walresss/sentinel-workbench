"""Evidence package of one validation run: everything needed to judge and repeat it, and what it does not say."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sentinel.db.models import ScopeDecision, ValidationRun
from sentinel.validation.execution import Execution
from sentinel.validation.framework import TestFramework
from sentinel.validation.project import Project

SCHEMA = "sentinel.validation-evidence/1"
LIVE_TARGET = "NOT_ASSESSED"  # shown with every run; there is no other value
_MAX_LOG_CHARS = 64 * 1024


def _log(data: bytes) -> dict[str, Any]:
    text = "".join(c if c.isprintable() or c in "\n\t" else " " for c in data.decode("utf-8", "replace"))
    return {"text": text[:_MAX_LOG_CHARS], "truncated": len(text) > _MAX_LOG_CHARS, "bytes": len(data)}


def assumptions(subject_kind: str) -> list[str]:
    common = ["The chain is empty except for what the test creates; accounts, balances and time are artificial."]
    if subject_kind == "fixture":
        return common
    return [
        *common,
        "The stored source is compiled with the recorded compiler release; it is not compared with deployed bytecode.",
        "External contracts, oracles, tokens and roles are whatever the test sets up, not their live counterparts.",
    ]


def conclusions(run: ValidationRun, result: str | None) -> tuple[str, list[str]]:
    """Fixed wording, so that no report can turn a local test into a statement about a live system."""
    fixture = run.subject_kind == "fixture"
    subject = f"the demonstration contract {run.fixture_id}" if fixture else f"source snapshot {run.snapshot_id}"
    if result == "REPRODUCED_LOCALLY":
        proves = f"In a local, isolated chain the test showed for {subject}: {run.statement}"
    elif result == "NOT_REPRODUCED":
        proves = f"In a local, isolated chain this one test did not show for {subject}: {run.statement}"
    else:
        proves = "Nothing. There is no usable test result."
    limits = [
        "That any live deployment can be exploited. No live chain was contacted or simulated.",
        "How severe the issue is, or whether a bounty programme would accept it.",
        "Anything about a real contract or about the linked finding; only the demonstration was tested."
        if fixture
        else "That the tested source is the code deployed at the contract address.",
    ]
    if result == "NOT_REPRODUCED":
        limits.append("That the code is safe. Another test or other preconditions could show the weakness.")
    return proves, limits


def build(
    run: ValidationRun, scope: ScopeDecision | None, project: Project, execution: Execution, framework: TestFramework
) -> dict[str, Any]:
    result = execution.verdict.result
    proves, limits = conclusions(run, result)
    gate: dict[str, Any] = {"required": False, "why": "the fixture is written and owned by this project"}
    if scope is not None:
        gate = {
            "required": True,
            "decision_id": str(scope.id),
            "result": scope.result,
            "reason": scope.reason,
            "membership": scope.membership,
            "policy_ids": [str(i) for i in scope.policy_ids],
            "decided_at": scope.decided_at.isoformat(),
        }
    return {
        "schema": SCHEMA,
        "validation_run_id": str(run.id),
        "job_id": str(run.job_id),
        "subject": {
            "kind": run.subject_kind,
            "finding_id": str(run.finding_id) if run.finding_id else None,
            "result_applies_to_finding": run.validated_finding_id is not None,
            "fixture_id": run.fixture_id,
            "fixture_sha256": run.fixture_sha256.hex() if run.fixture_sha256 else None,
            "snapshot_id": str(run.snapshot_id) if run.snapshot_id else None,
        },
        "scope": gate,
        "statement": run.statement,
        "preconditions": run.preconditions,
        "assumptions": assumptions(run.subject_kind),
        "environment": {
            "type": run.environment,
            "network": run.network,
            "broadcast": run.broadcast,
            "fork_of_live_chain": False,
            "runtime": execution.runtime,
            "isolation": execution.isolation,
            "variables": execution.env,
            "network_isolation_confirmed": execution.isolated,
            "environment_removed": all(r.environment_removed for _, r in execution.runs),
            "limits": run.limits,
        },
        "project": {
            "files": project.file_hashes(),
            "test_sha256": run.test_sha256.hex(),
            "test_origin": run.test_origin,
            "ai_output_id": str(run.ai_output_id) if run.ai_output_id else None,
            "compiler_version": run.compiler_version,
        },
        "framework": {
            "name": framework.name,
            "pinned_version": framework.pinned_version,
            "reported_version": execution.framework_version,
            "image_digest": execution.image_digest,
        },
        "commands": [
            {
                "argv": list(command.argv),
                "exit_code": ran.exit_code,
                "timed_out": ran.timed_out,
                "cancelled": ran.cancelled,
                "started_at": ran.started_at.isoformat(),
                "finished_at": ran.finished_at.isoformat(),
                "cpu_seconds": ran.cpu_seconds,
                "peak_memory_bytes": ran.peak_memory_bytes,
                "stdout": _log(ran.stdout),
                "stderr": _log(ran.stderr),
            }
            for command, ran in execution.runs
        ],
        "tests": [vars(case) for case in execution.cases],
        "result": result,
        "reason": execution.verdict.reason,
        "expected_result": run.expected_result,
        "as_expected": None if run.expected_result is None else run.expected_result == result,
        "live_target": LIVE_TARGET,
        "proves": proves,
        "does_not_prove": limits,
        "recorded_at": datetime.now(UTC).isoformat(),
    }
