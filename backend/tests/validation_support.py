"""Test doubles of the validation engine.

``ScriptedRunner`` is NOT a sandbox and executes nothing: it returns prepared bytes in the published format of
``forge test --json``. It tests the engine around the runner. It says nothing about Foundry, the EVM or isolation;
``test_real_tools.py`` and ``test_sandbox_appcontainer.py`` run those.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from sentinel.auth.permissions import Permission
from sentinel.auth.service import AuthService
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.ids import uuid7
from sentinel.db.models import Approval, BountyProgram, Contract, Finding, ProgramAsset, ProgramPolicy
from sentinel.db.session import transaction
from sentinel.jobs.queue import deferral_app
from sentinel.jobs.validation import request_validation
from sentinel.sandbox.argv import ArgvProfile, validate_argv
from sentinel.sandbox.runner import RuntimeStatus, SandboxResult, SandboxSpec
from sentinel.validation.framework import FOUNDRY, Verdict
from sentinel.validation.service import Prepared, ValidationService, run_validation

DIGEST = "sha256:" + "5e" * 32
SUITE = "test/Claim.t.sol:ClaimTest"
MARKER = "SENTINEL_CLAIM_NOT_SHOWN"
VERSION = b"forge Version: 1.10.1\nCommit SHA: 00\nBuild Timestamp: 2026-11-26T00:00:00Z (0)\nBuild Profile: dist\n"
TEST_SOURCE = f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import {{Risky}} from "target/Risky.sol";

contract ClaimTest {{
    function test_preconditions() public {{
        require(address(new Risky()) != address(0), "deployed");
    }}

    function test_claim() public {{
        require(false, "{MARKER}");
    }}
}}
"""


def case(status: str = "Success", reason: str | None = None, logs: list[str] | None = None) -> dict[str, Any]:
    return {"status": status, "reason": reason, "decoded_logs": logs or [], "logs": [], "kind": {"Unit": {"gas": 1}}}


def forge(claim: dict[str, Any], preconditions: dict[str, Any] | None = None, **extra: Any) -> bytes:
    results = {"test_preconditions()": preconditions or case(), "test_claim()": claim, **extra}
    return json.dumps({SUITE: {"duration": "1ms", "test_results": results, "warnings": []}}).encode()


SHOWN, NOT_SHOWN = forge(case()), forge(case("Failure", MARKER))


def result(stdout: bytes = b"", exit_code: int | None = 0, **kw: Any) -> SandboxResult:
    now = datetime.now(UTC)
    values: dict[str, Any] = {"network_isolated": True, "environment_removed": True, **kw}
    return SandboxResult(exit_code=exit_code, stdout=stdout, started_at=now, finished_at=now, **values)


@dataclass
class ScriptedRunner:
    """Returns ``version`` for the version query and ``test`` for the test command; records what it was given."""

    test: SandboxResult | Exception = field(default_factory=lambda: result(SHOWN))
    version: SandboxResult = field(default_factory=lambda: result(VERSION))
    available: bool = True
    runtime: str = "scripted"
    tools: dict[str, str] = field(default_factory=dict)  # version by command, for a runner that pins its own tools
    during: Callable[[], None] = lambda: None
    specs: list[SandboxSpec] = field(default_factory=list)
    inputs: list[Path | None] = field(default_factory=list)
    seen: dict[str, str] = field(default_factory=dict)

    def runtime_status(self) -> RuntimeStatus:
        reason = "scripted test double" if self.available else "scripted as unavailable"
        return RuntimeStatus(runtime=self.runtime, available=self.available, reason=reason, host_platform="test")

    def image_digest(self, executable: str) -> str | None:
        return DIGEST if self.tools else None

    def installed(self, executable: str) -> str:
        if executable not in self.tools:
            raise SentinelError(ErrorClass.TOOL_UNAVAILABLE, f"{executable} is not installed")
        return self.tools[executable]

    def run(
        self,
        spec: SandboxSpec,
        profile: ArgvProfile,
        *,
        input_dir: Path | None = None,
        should_abort: Callable[[], bool] = lambda: False,
    ) -> SandboxResult:
        validate_argv(profile, spec.argv)
        self.specs.append(spec)
        self.inputs.append(input_dir)
        if spec.argv == FOUNDRY.version_command.argv:
            return self.version
        assert input_dir is not None
        self.seen = {p.relative_to(input_dir).as_posix(): p.read_text("utf-8") for p in input_dir.rglob("*.*")}
        self.during()
        if isinstance(self.test, Exception):
            raise self.test
        return self.test


def scripted(stdout: bytes) -> ScriptedRunner:
    return ScriptedRunner(test=result(stdout, 0 if b'"Failure"' not in stdout else 1))


def failing(error: ErrorClass = ErrorClass.TRANSIENT) -> ScriptedRunner:
    return ScriptedRunner(test=SentinelError(error, "the runner failed"))


def allow_testing(
    session: Session,
    contract_id: uuid.UUID,
    user_id: uuid.UUID,
    *,
    in_scope: bool = True,
    program_id: uuid.UUID | None = None,
    **fields: Any,
) -> ProgramPolicy:
    """Approved programme rules that name the contract, written directly: for tests not about recording them."""
    now = datetime.now(UTC)
    contract = session.get(Contract, contract_id)
    assert contract is not None
    if program_id is None:
        program = BountyProgram(slug=f"synthetic-{uuid.uuid4().hex[:12]}", name="Synthetic programme",
                                operator="Synthetic operator", platform="self_hosted", created_by=user_id)  # fmt: skip
        session.add(program)
        session.flush()
        program_id = program.id
    approval = Approval(subject_type="program_policy", subject_id=uuid7(), decision="approved", approver_id=user_id,
                        reason="synthetic test approval")  # fmt: skip
    session.add(approval)
    session.flush()
    values: dict[str, Any] = {
        "version": 1, "source_url": "https://example.org/rules", "source_version": None,
        "checked_at": now - timedelta(days=1), "valid_until": now + timedelta(days=30), "program_status": "active",
        "summary": "synthetic rules", "accepted_classes": [], "excluded_classes": [], "local_testing": "permitted",
        "fork_testing": "not_stated", "testnet_testing": "forbidden", "mainnet_testing": "forbidden",
        "testing_notes": "", "severity_rules": [{"level": "High", "criteria": "synthetic"}], "severity_notes": "",
        "disclosure_channel": "synthetic form", "disclosure_rules": "synthetic rules", "origin": "operator",
        "content_sha256": b"0" * 32, "status": "approved", "approval_id": approval.id, **fields,
    }  # fmt: skip
    policy = ProgramPolicy(program_id=program_id, created_by=user_id, **values)
    session.add(policy)
    session.flush()
    session.add(
        ProgramAsset(policy_id=policy.id, asset_type="contract_address", in_scope=in_scope, label="Synthetic asset",
                     chain_id=contract.chain_id, address=contract.address, source_note="synthetic note")
    )  # fmt: skip
    session.flush()
    return policy


@dataclass
class Engine:
    """Requests and runs validations with a scripted runner instead of an isolated tier."""

    factory: sessionmaker[Session]
    settings: Settings
    username: str

    @property
    def store(self) -> FilesystemArtifactStore:
        return FilesystemArtifactStore(self.settings.artifact_root)

    def user_id(self) -> uuid.UUID:
        with transaction(self.factory) as session:
            return AuthService(session, self.settings).local_operator(self.username, Permission.READ)

    def allow(self, finding_id: str, **fields: Any) -> uuid.UUID:
        by = self.user_id()
        with transaction(self.factory) as session:
            finding = session.get(Finding, uuid.UUID(finding_id))
            assert finding is not None
            return allow_testing(session, finding.contract_id, by, **fields).id

    def request(self, prepare: Callable[[ValidationService], Prepared]) -> tuple[uuid.UUID, uuid.UUID, str]:
        """(run, job, job state) of a request on a host that claims to have a runner and an image."""
        configured = self.settings.model_copy(update={"validation_image_digest": DIGEST})
        with transaction(self.factory) as session:
            principal = AuthService(session, self.settings).local_principal(self.username, Permission.READ)
            made = request_validation(
                session, self.store, deferral_app(), ScriptedRunner(), configured,
                prepare(ValidationService(session, self.store)),
                principal=principal, key=f"test:validation:{uuid7()}", correlation_id=None,
            )  # fmt: skip
            return made.run.id, made.job.id, made.job.state

    def request_target(self, finding_id: str, test_source: str = TEST_SOURCE) -> tuple[uuid.UUID, uuid.UUID, str]:
        return self.request(
            lambda service: service.prepare_target(
                uuid.UUID(finding_id),
                statement="synthetic statement",
                preconditions=["synthetic precondition"],
                test_source=test_source,
                ai_output_id=None,
            )
        )

    def run(self, job_id: uuid.UUID, runner: ScriptedRunner) -> Verdict:
        _, verdict = run_validation(self.factory, self.store, job_id, sandbox=runner, image_digest=DIGEST)
        return verdict

    def target_result(self, finding_id: str, stdout: bytes = SHOWN) -> uuid.UUID:
        self.allow(finding_id)
        run_id, job_id, _ = self.request_target(finding_id)
        self.run(job_id, scripted(stdout))
        return run_id
