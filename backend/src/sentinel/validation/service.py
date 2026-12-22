"""Validation runs (ADR-041): what is tested, whether it may run, and what its result changes.

Order of every run: build the project from stored, hashed files -> ask the scope gate (targets only) -> record the run
-> in the isolated tier ask the gate again -> execute -> store evidence and result together.

A result describes one local test. ``REPRODUCED_LOCALLY`` never means that a live deployment can be exploited, and a
demonstration fixture never says anything about a finding: it only shows that the engine tells the variants apart.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Collection
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from sentinel.analysis.service import AnalysisService, redacted
from sentinel.audit import service as audit
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import VALIDATION_CONCLUSIVE, Job, ScopeDecision, ValidationRun
from sentinel.db.repositories import ContractRepository, FindingRepository, Page, ValidationRepository
from sentinel.db.session import transaction
from sentinel.sandbox.runner import SandboxRunner
from sentinel.scope.gate import ScopeService
from sentinel.validation import evidence
from sentinel.validation.execution import LIMITS, Execution, execute
from sentinel.validation.fixtures import LoadedFixture
from sentinel.validation.framework import FOUNDRY, TestFramework, Verdict
from sentinel.validation.project import MEDIA_TYPE, Project, load_project, target_project

MAX_STORED_BYTES = 64 * 1024 * 1024
_CLOSED = ("rejected", "duplicate_candidate")


@dataclass(frozen=True)
class Prepared:
    """A request that passed the input checks. Nothing is stored or authorized yet."""

    project: Project
    statement: str
    preconditions: list[str]
    test_origin: str
    fixture: LoadedFixture | None = None
    finding_id: uuid.UUID | None = None
    contract_id: uuid.UUID | None = None  # targets only: the contract the scope gate is asked about
    snapshot_id: uuid.UUID | None = None
    ai_output_id: uuid.UUID | None = None

    @property
    def subject(self) -> str:
        return self.fixture.spec.id if self.fixture else str(self.finding_id)


class ValidationService:
    def __init__(self, session: Session, artifacts: FilesystemArtifactStore) -> None:
        self._s = session
        self._artifacts = artifacts
        self._repo = ValidationRepository(session)
        self._findings = FindingRepository(session)

    # --- read models ----------------------------------------------------------------------------------------------
    def get(self, run_id: uuid.UUID) -> tuple[ValidationRun, Job]:
        found = self._repo.run(run_id)
        if found is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "validation run not found")
        return found

    def page(
        self, *, finding_id: uuid.UUID | None, fixture_id: str | None, limit: int, cursor: uuid.UUID | None
    ) -> Page[tuple[ValidationRun, Job]]:
        return self._repo.runs_page(finding_id=finding_id, fixture_id=fixture_id, limit=limit, cursor=cursor)

    def evidence(self, run_id: uuid.UUID) -> bytes:
        run, _ = self.get(run_id)
        if run.evidence_artifact_id is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "this run has no evidence: nothing was executed")
        return self._artifacts.read(self._s, run.evidence_artifact_id)

    # --- requests -------------------------------------------------------------------------------------------------
    def prepare_fixture(self, fixture: LoadedFixture, finding_id: uuid.UUID | None) -> Prepared:
        """``finding_id`` only notes why someone ran the demonstration; the finding never gets its result."""
        if finding_id is not None and self._findings.get(finding_id) is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "finding not found")
        spec = fixture.spec
        return Prepared(
            fixture.project, spec.statement, list(spec.preconditions), "fixture", fixture=fixture, finding_id=finding_id
        )

    def prepare_target(
        self,
        finding_id: uuid.UUID,
        *,
        statement: str,
        preconditions: list[str],
        test_source: str | None,
        ai_output_id: uuid.UUID | None,
    ) -> Prepared:
        finding = self._findings.get(finding_id)
        if finding is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "finding not found")
        if finding.status in _CLOSED:
            raise SentinelError(ErrorClass.CONFLICT, f"a {finding.status} finding is not validated; reopen it first")
        if (test_source is None) == (ai_output_id is None):
            raise SentinelError(ErrorClass.INVALID_INPUT, "give either test_source or ai_output_id")
        if ai_output_id is not None:
            test_source = self._accepted_test(finding_id, ai_output_id)
        snapshot = ContractRepository(self._s).snapshot(finding.snapshot_id)
        if snapshot is None or snapshot.language != "solidity":
            raise SentinelError(ErrorClass.INVALID_INPUT, "only Solidity source can be tested")
        project = target_project(
            AnalysisService(self._s, self._artifacts).files(snapshot.id),
            str(test_source),
            compiler_version=snapshot.compiler_version,
            settings=snapshot.compiler_settings,
        )
        return Prepared(
            project,
            statement,
            preconditions,
            "ai_proposal" if ai_output_id else "analyst",
            finding_id=finding_id,
            contract_id=finding.contract_id,
            snapshot_id=snapshot.id,
            ai_output_id=ai_output_id,
        )

    def _accepted_test(self, finding_id: uuid.UUID, ai_output_id: uuid.UUID) -> str:
        output = self._findings.ai_output(ai_output_id)
        if (
            output is None
            or output.finding_id != finding_id
            or output.kind != "TEST_PROPOSAL"
            or output.review_status != "accepted"
        ):
            raise SentinelError(
                ErrorClass.INVALID_INPUT, "ai_output_id must name a test proposal for this finding that was accepted"
            )
        return str(output.payload["test_source"])

    def create(
        self,
        prepared: Prepared,
        job: Job,
        *,
        by: uuid.UUID,
        scope: ScopeDecision | None,
        framework: TestFramework = FOUNDRY,
    ) -> ValidationRun:
        """Record the request in the job's transaction. A blocked request is a finished run that says why."""
        fixture = prepared.fixture
        stored = self._artifacts.put(self._s, prepared.project.document(), MEDIA_TYPE, max_bytes=MAX_STORED_BYTES)
        blocked = job.state == "BLOCKED"
        run = self._repo.add(
            ValidationRun(
                job_id=job.id,
                subject_kind="fixture" if fixture else "target",
                fixture_id=fixture.spec.id if fixture else None,
                fixture_sha256=fixture.sha256 if fixture else None,
                finding_id=prepared.finding_id,
                validated_finding_id=None if fixture else prepared.finding_id,
                snapshot_id=prepared.snapshot_id,
                scope_decision_id=scope.id if scope else None,
                scope_result=scope.result if scope else None,
                test_origin=prepared.test_origin,
                ai_output_id=prepared.ai_output_id,
                statement=prepared.statement,
                preconditions=prepared.preconditions,
                project_artifact_id=stored.id,
                test_sha256=prepared.project.test_sha256,
                framework=framework.name,
                compiler_version=prepared.project.compiler_version,
                argv=list(framework.test_command.argv),
                limits=LIMITS.as_dict(),
                expected_result=fixture.spec.expected_result if fixture else None,
                result="BLOCKED" if blocked else None,
                result_reason=f"{job.error_class}: {job.blocked_reason}" if blocked else "",
                finished_at=datetime.now(UTC) if blocked else None,
                usage_mode=job.usage_mode,
                requested_by=by,
            )
        )
        details = {"subject": prepared.subject, "test_origin": run.test_origin, "result": run.result}
        self._audit(run, "validation.requested", details, by=by)
        return run

    # --- worker side ----------------------------------------------------------------------------------------------
    def begin(self, job_id: uuid.UUID) -> tuple[ValidationRun, Project | None]:
        """Lock and start the run. No project is returned when it already ended or may no longer run."""
        run = self._repo.run_of_job(job_id, lock=True)
        if run is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "this job has no validation run")
        if run.result is not None:
            return run, None
        finding = self._findings.get(run.validated_finding_id) if run.validated_finding_id else None
        if finding is not None:  # a target: permission may have ended while the job waited
            decision = ScopeService(self._s).check(finding.contract_id, "execution")
            run.scope_decision_id, run.scope_result = decision.id, decision.result
            if decision.result != "IN_SCOPE":
                self._end(run, Verdict("BLOCKED", f"SCOPE_BLOCKED: {decision.result}: {decision.reason}"))
                return run, None
        run.started_at = datetime.now(UTC)
        self._s.flush()
        return run, load_project(self._artifacts.read(self._s, run.project_artifact_id))

    def finish(
        self, job_id: uuid.UUID, project: Project, execution: Execution, framework: TestFramework
    ) -> ValidationRun:
        """Store evidence, result and the finding's new state in one transaction."""
        run = self._repo.run_of_job(job_id, lock=True)
        if run is None:  # pragma: no cover - runs are never deleted
            raise SentinelError(ErrorClass.NOT_FOUND, "this job has no validation run")
        if run.result is not None:  # another attempt already recorded the end; that result stands
            return run
        run.framework_version, run.image_digest = execution.framework_version, execution.image_digest
        run.isolation = execution.isolation
        if execution.runs:
            scope = self._repo.scope_decision(run.scope_decision_id) if run.scope_decision_id else None
            document = redacted(evidence.build(run, scope, project, execution, framework))
            data = json.dumps(document, sort_keys=True, indent=1, ensure_ascii=False).encode("utf-8", "replace")
            stored = self._artifacts.put(self._s, data, "application/json", max_bytes=MAX_STORED_BYTES)
            run.evidence_artifact_id = stored.id
        self._end(run, execution.verdict)
        if run.validated_finding_id is not None and run.result in VALIDATION_CONCLUSIVE:
            self._apply(run, run.validated_finding_id)
        return run

    def _end(self, run: ValidationRun, verdict: Verdict) -> None:
        run.result, run.result_reason = verdict.result, redacted(verdict.reason)[:1000]
        run.finished_at = datetime.now(UTC)
        self._s.flush()
        self._audit(run, "validation.finished", {"result": run.result, "isolation": run.isolation})

    def _apply(self, run: ValidationRun, finding_id: uuid.UUID) -> None:
        finding = self._findings.get_for_update(finding_id)
        if finding is None:  # pragma: no cover - foreign key
            return
        relied_on = (
            finding.status in ("validated_in_test", "report_ready") or finding.exploitability == "demonstrated_in_test"
        )
        if relied_on and run.result != "REPRODUCED_LOCALLY":
            # A person confirmed this finding; a worker does not undo that. The finding shows VALIDATION_DISAGREES.
            self._audit(run, "validation.disagrees", {"finding_id": str(finding.id), "result": run.result})
            return
        before = finding.validation_state
        finding.validation_state, finding.validation_run_id = str(run.result), run.id
        finding.revision += 1
        self._s.flush()
        details = {"finding_id": str(finding.id), "from": before, "to": finding.validation_state}
        self._audit(run, "finding.validation_recorded", details)

    def _audit(self, run: ValidationRun, action: str, details: dict[str, Any], by: uuid.UUID | None = None) -> None:
        audit.record(
            self._s,
            actor_type="user" if by else "worker",
            actor_id=by,
            action=action,
            object_type="validation_run",
            object_id=str(run.id),
            details=details,
        )


def run_validation(
    factory: sessionmaker[Session],
    artifacts: FilesystemArtifactStore,
    job_id: uuid.UUID,
    *,
    sandbox: SandboxRunner,
    image_digest: str | None,
    framework: TestFramework = FOUNDRY,
    should_abort: Callable[[], bool] = lambda: False,
    owned: Collection[Project] = (),
) -> tuple[uuid.UUID, Verdict]:
    """One validation run from its recorded request to its recorded end. Repeating it changes nothing."""
    with transaction(factory) as session:
        run, project = ValidationService(session, artifacts).begin(job_id)
        if project is None:
            return run.id, Verdict(run.result or "", run.result_reason)
    execution = execute(
        project, sandbox=sandbox, image_digest=image_digest, framework=framework, should_abort=should_abort,
        owned=owned,
    )  # fmt: skip
    with transaction(factory) as session:
        run = ValidationService(session, artifacts).finish(job_id, project, execution, framework)
        return run.id, Verdict(run.result or "", run.result_reason)
