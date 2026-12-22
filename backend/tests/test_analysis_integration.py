"""Analysis runs on PostgreSQL: recording, traceability, failures, reuse, API and a real worker.

Runs use real limited child processes. Slither does not run here; its unavailability is what is tested.
"""

from __future__ import annotations

import dataclasses
import json
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from sentinel.analysis.external import run_slither
from sentinel.analysis.lexical import ENGINE_ID, ENGINE_VERSION
from sentinel.analysis.process import Limits
from sentinel.analysis.service import AnalysisService, RunOutcome, run_builtin
from sentinel.chains.service import ChainService
from sentinel.compliance.registry import load_registry, sync_registry
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import to_checksum
from sentinel.core.platform import IS_WINDOWS
from sentinel.db.models import SourceSnapshot, ToolRun
from sentinel.db.session import transaction
from sentinel.providers.catalog import load_provider_catalog, sync_providers

from .conftest import LoggedIn, wait_for
from .validation_support import ScriptedRunner, result

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not IS_WINDOWS, reason="the limited process uses Windows Job Objects"),
]
FIXTURES = Path(__file__).parent / "fixtures" / "solidity"
PERSONAL = "personal_non_commercial_research"


@pytest.fixture(scope="module")
def ready(factory: sessionmaker[Session], settings: Settings) -> sessionmaker[Session]:
    with transaction(factory) as session:
        sync_registry(session, load_registry(settings.compliance_registry_path))
    with transaction(factory) as session:
        ChainService(session).import_chains(
            settings.chain_data_dir, settings.chains_enabled_path, usage_mode=settings.usage_mode, actor_id=None
        )
    with transaction(factory) as session:
        sync_providers(session, load_provider_catalog(settings.providers_config_path))
    return factory


def upload(user: LoggedIn, files: dict[str, str], version: str = "0.8.24") -> str:
    address = to_checksum(uuid.uuid4().bytes + b"\x06\x06\x06\x06")
    contract = user.post("/api/v1/contracts", json={"chain_id": 1, "address": address}).json()
    body = {"files": [{"path": p, "content": c} for p, c in files.items()], "compiler_version": version,
            "attestation": "project-authored test fixture"}  # fmt: skip
    response = user.post(f"/api/v1/contracts/{contract['id']}/sources", json=body)
    assert response.status_code == 201, response.text
    return str(response.json()["snapshot"]["id"])


def fixture(name: str) -> dict[str, str]:
    return {name: (FIXTURES / name).read_text("utf-8")}


def job_of(factory: sessionmaker[Session], snapshot_id: str) -> uuid.UUID:
    """The automatic analysis job that uploading the snapshot submitted."""
    with factory() as session:
        row = session.execute(
            text("SELECT id FROM job WHERE job_type = 'analysis.builtin' AND input->>'snapshot_id' = :s"),
            {"s": snapshot_id},
        ).one()
    return uuid.UUID(str(row.id))


def analyze(factory: sessionmaker[Session], settings: Settings, snapshot_id: str, **kw: Any) -> RunOutcome:
    store = FilesystemArtifactStore(settings.artifact_root)
    return run_builtin(factory, store, uuid.UUID(snapshot_id), job_id=job_of(factory, snapshot_id),
                       usage_mode=PERSONAL, **kw)  # fmt: skip


def stored(factory: sessionmaker[Session], settings: Settings, run_id: uuid.UUID) -> tuple[ToolRun, list[Any]]:
    with factory() as session:
        service = AnalysisService(session, FilesystemArtifactStore(settings.artifact_root))
        run, warnings = service.run(run_id), service.warnings(run_id, limit=500, cursor=None).items
        session.expunge_all()
        return run, warnings


def test_result_is_traceable_to_the_source_hash(
    ready: sessionmaker[Session], settings: Settings, login: Callable[[str], LoggedIn]
) -> None:
    snapshot_id = upload(login("analyst"), fixture("Risky.sol"))
    outcome = analyze(ready, settings, snapshot_id)
    assert (outcome.status, outcome.warnings, outcome.reused) == ("COMPLETED", 5, False)
    run, warnings = stored(ready, settings, outcome.run_id)
    with ready() as session:
        snapshot = session.get(SourceSnapshot, uuid.UUID(snapshot_id))
        assert snapshot is not None
        assert run.input_bundle_sha256 == snapshot.bundle_sha256
        raw = AnalysisService(session, FilesystemArtifactStore(settings.artifact_root)).raw_output(run.id)
    document = json.loads(raw)
    assert len(document["files"][0]["observations"]) == len(warnings) == run.finding_count
    assert (run.tool, run.tool_version, run.isolation, run.exit_code) == ("sentinel-lexical", "2", "limited_process", 0)
    assert run.limits["memory_mb"] == 512 and run.duration_ms and run.max_rss_bytes
    assert {w.excerpt.strip() for w in warnings if w.detector_id == "tx-origin"} == {
        'require(tx.origin == owner, "not owner");'
    }
    again = analyze(ready, settings, snapshot_id)
    assert again.reused and again.run_id == outcome.run_id  # same snapshot and tool version: not repeated


def test_safe_fixture_has_a_completed_run_and_no_warning(
    ready: sessionmaker[Session], settings: Settings, login: Callable[[str], LoggedIn]
) -> None:
    outcome = analyze(ready, settings, upload(login("analyst"), fixture("Safe.sol")))
    run, warnings = stored(ready, settings, outcome.run_id)
    assert (run.status, run.finding_count, warnings) == ("COMPLETED", 0, [])


@pytest.mark.parametrize(
    ("kwargs", "status", "error_class", "reason"),
    [
        ({"code": "raise SystemExit(3)"}, "FAILED", "PERMANENT", "exit code 3"),
        ({"code": "print('not json')"}, "FAILED", "INVALID_RESPONSE", "not JSON"),
        ({"code": "import time; time.sleep(30)", "limits": Limits(wall_seconds=1)}, "TIMED_OUT", "TIMED_OUT", "time"),
        ({"code": "exec('while 1: sys.stdout.write(chr(65) * 65536)')", "limits": Limits(output_bytes=100_000)},
         "FAILED", "PERMANENT", "output limit"),
        ({"code": "import time; time.sleep(30)", "should_abort": lambda: True}, "CANCELLED", None, "cancelled"),
    ],
    ids=["crash", "garbage", "timeout", "output", "cancelled"],
)  # fmt: skip
def test_failures_are_recorded_and_never_produce_warnings(
    ready: sessionmaker[Session], settings: Settings, login: Callable[[str], LoggedIn],
    kwargs: Any, status: str, error_class: str | None, reason: str,
) -> None:  # fmt: skip
    snapshot_id = upload(login("analyst"), fixture("Risky.sol"))
    outcome = analyze(ready, settings, snapshot_id, **kwargs)
    run, warnings = stored(ready, settings, outcome.run_id)
    assert (run.status, run.error_class, warnings, run.stdout_artifact_id) == (status, error_class, [], None)
    assert reason in run.status_reason and run.finished_at is not None
    assert analyze(ready, settings, snapshot_id).status == "COMPLETED"  # a failed run is not reused


def test_interrupted_runs_do_not_stay_running_and_the_database_rejects_phantom_findings(
    ready: sessionmaker[Session], settings: Settings, login: Callable[[str], LoggedIn]
) -> None:
    snapshot_id = upload(login("analyst"), fixture("Risky.sol"))
    with transaction(ready) as session:
        service = AnalysisService(session, FilesystemArtifactStore(settings.artifact_root))
        run, _ = service.start(
            uuid.UUID(snapshot_id), job_id=job_of(ready, snapshot_id), usage_mode=PERSONAL, tool=ENGINE_ID,
            version=ENGINE_VERSION, profile="other", argv=["python"], isolation="limited_process",
            limits=Limits().as_dict(),
        )  # fmt: skip
        crashed = run.id
    assert analyze(ready, settings, snapshot_id).status == "COMPLETED"
    run, _ = stored(ready, settings, crashed)
    assert run.status == "FAILED" and "worker stopped" in run.status_reason
    with pytest.raises(IntegrityError), transaction(ready) as session:
        session.execute(text("UPDATE tool_run SET finding_count = 1 WHERE id = :r"), {"r": crashed})
    with pytest.raises(IntegrityError, match="ck_tool_run_pinned_tools"), transaction(ready) as session:
        session.execute(text("UPDATE tool_run SET isolation = 'appcontainer' WHERE id = :r"), {"r": crashed})


def test_credentials_and_host_paths_are_redacted_in_stored_output(
    ready: sessionmaker[Session], settings: Settings, login: Callable[[str], LoggedIn]
) -> None:
    source = f'import "https://user:hunter2hunter2@example.com/A.sol";\nimport "{Path.home().as_posix()}/B.sol";'
    outcome = analyze(ready, settings, upload(login("analyst"), {"A.sol": source}))
    with ready() as session:
        raw = AnalysisService(session, FilesystemArtifactStore(settings.artifact_root)).raw_output(outcome.run_id)
    assert b"hunter2" not in raw and Path.home().name.encode() not in raw and b"[host path]" in raw


def test_slither_request_is_blocked_and_recorded_honestly(
    ready: sessionmaker[Session], login: Callable[[str], LoggedIn]
) -> None:
    analyst = login("analyst")
    snapshot_id = upload(analyst, fixture("Risky.sol"))
    body = analyst.post(f"/api/v1/snapshots/{snapshot_id}/analyses", json={"engine": "slither"}).json()
    assert (body["job"]["state"], body["job"]["error_class"]) == ("BLOCKED", "SANDBOX_UNAVAILABLE")
    run = body["unavailable_run"]
    assert (run["status"], run["tool_version"], run["finding_count"]) == ("TOOL_UNAVAILABLE", None, 0)
    assert run["isolation"] == "none" and run["has_raw_output"] is False
    assert analyst.client.get(f"/api/v1/tool-runs/{run['id']}/raw").status_code == 404


@dataclasses.dataclass
class ScriptedSlither(ScriptedRunner):
    """Answers the version query and gives back a prepared end of the analysis. Nothing is executed."""

    runtime: str = "appcontainer"
    tools: dict[str, str] = dataclasses.field(default_factory=lambda: {"slither": "0.11.6", "solc": "0.8.30"})
    digest: str = "sha256:" + "a1" * 32

    def image_digest(self, executable: str) -> str | None:
        return self.digest

    def run(self, spec: Any, profile: Any, *, input_dir: Path | None = None, **_: Any) -> Any:
        self.specs.append(spec)
        if input_dir is None:
            return result(b"0.11.6\n")
        if isinstance(self.test, Exception):
            raise self.test
        return self.test


CLEAN = b'{"success": true, "error": null, "results": {}}'


def test_how_a_slither_run_can_end(
    ready: sessionmaker[Session], settings: Settings, login: Callable[[str], LoggedIn]
) -> None:
    snapshot_id = upload(login("analyst"), fixture("Risky.sol"), "0.8.30")
    store = FilesystemArtifactStore(settings.artifact_root)

    def slither(runner: ScriptedSlither) -> RunOutcome:
        return run_slither(
            ready, store, uuid.UUID(snapshot_id), job_id=job_of(ready, snapshot_id), usage_mode=PERSONAL, sandbox=runner
        )

    for ended, status, reason in (
        (result(CLEAN, network_isolated=False), "FAILED", "isolation"),
        (result(CLEAN, environment_removed=False), "FAILED", "cleanup"),
        (result(CLEAN, timed_out=True, exit_code=None), "TIMED_OUT", "time"),
        (result(CLEAN, cancelled=True, exit_code=None), "CANCELLED", ""),
        (result(CLEAN, output_truncated=True), "FAILED", "output"),
        (result(b"", 1), "FAILED", "exit"),
        (result(b"no document"), "FAILED", ""),
        (SentinelError(ErrorClass.SANDBOX_UNAVAILABLE, "closed meanwhile"), "FAILED", "closed meanwhile"),
    ):
        outcome = slither(ScriptedSlither(test=ended))
        assert (outcome.status, outcome.warnings) == (status, 0) and reason in outcome.reason.lower(), outcome

    first = ScriptedSlither(test=result(CLEAN))
    done = slither(first)
    assert (done.status, done.reused) == ("COMPLETED", False)
    again = ScriptedSlither(test=result(CLEAN))
    assert slither(again).reused and len(again.specs) == 1  # only the version query
    changed = ScriptedSlither(test=result(CLEAN), digest="sha256:" + "b2" * 32)
    assert slither(changed).reused is False  # other tool files: the old result does not count


def test_new_source_is_analyzed_automatically_by_a_real_worker(
    ready: sessionmaker[Session], login: Callable[[str], LoggedIn], start_worker: Callable[[str], Any]
) -> None:
    analyst = login("analyst")
    snapshot_id = upload(analyst, fixture("Risky.sol"))
    health = [
        analyst.post(f"/api/v1/analyzers/{e}/health-checks").json()["id"] for e in ("sentinel-lexical", "slither")
    ]
    start_worker("analysis-worker")

    def finished_run() -> Any:
        runs = analyst.client.get(f"/api/v1/snapshots/{snapshot_id}/tool-runs").json()
        return runs[0] if runs and runs[0]["finished_at"] else None

    run = wait_for(finished_run, timeout=90, interval=0.5)
    assert run["status"] == "COMPLETED" and run["assessment"] == "unvalidated_tool_warning"
    first = analyst.client.get(f"/api/v1/tool-runs/{run['id']}/warnings", params={"limit": 3}).json()
    rest = analyst.client.get(f"/api/v1/tool-runs/{run['id']}/warnings", params={"cursor": first["next_cursor"]}).json()
    items = first["items"] + rest["items"]
    assert len({w["id"] for w in items}) == 5 and all(w["assessment"] == "unvalidated_tool_warning" for w in items)
    raw = analyst.client.get(f"/api/v1/tool-runs/{run['id']}/raw")
    assert raw.headers["content-disposition"].startswith("attachment") and raw.json()["engine"] == "sentinel-lexical"

    def output(job_id: str) -> Any:
        job = analyst.client.get(f"/api/v1/jobs/{job_id}").json()
        return job["result"]["output"] if job["state"] == "SUCCEEDED" else None

    builtin, slither = (wait_for(lambda i=i: output(i), timeout=60, interval=0.5) for i in health)  # type: ignore[misc]
    assert (builtin["available"], builtin["version"]) == (True, "2")
    assert (slither["available"], slither["version"]) == (False, None)


def test_analysis_permissions(ready: sessionmaker[Session], login: Callable[[str], LoggedIn]) -> None:
    snapshot_id = upload(login("analyst"), fixture("Safe.sol"))
    viewer = login("viewer")
    assert viewer.post(f"/api/v1/snapshots/{snapshot_id}/analyses", json={}).status_code == 403
    assert viewer.client.get(f"/api/v1/snapshots/{snapshot_id}/tool-runs").status_code == 200
    analyst = login("analyst")
    assert analyst.post(f"/api/v1/snapshots/{uuid.uuid4()}/analyses", json={}).status_code == 404
    assert analyst.post(f"/api/v1/snapshots/{snapshot_id}/analyses", json={"engine": "rm -rf"}).status_code == 422
