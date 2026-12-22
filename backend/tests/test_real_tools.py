"""The approved tools for real (ADR-045): Slither, solc and Foundry in the AppContainer, started by a real worker.

Needs the installed tools: ``SENTINEL_TEST_SANDBOX_DIR`` names the folder that ``sentinel.cli sandbox-install`` filled.
Without it these tests are skipped, and nothing may be said about the tools.
"""

from __future__ import annotations

import json
import os
import subprocess
import uuid
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.orm import Session, sessionmaker

from sentinel import demo as demo_command
from sentinel.analysis.adapters import SLITHER, ParsedOutput, detect_slither, slither_command
from sentinel.analysis.engines import engine_statuses
from sentinel.analysis.external import LIMITS, write_input
from sentinel.core.config import BACKEND_ROOT, REPO_ROOT, Settings
from sentinel.core.errors import SentinelError
from sentinel.sandbox import build_sandbox_runner
from sentinel.sandbox.appcontainer import AppContainerRunner
from sentinel.sandbox.argv import ArgvProfile
from sentinel.sandbox.runner import SandboxSpec
from sentinel.sandbox.toolchain import approved_compilers, solc_tool
from sentinel.validation.fixtures import load_fixtures

from . import test_findings_integration as findings
from .conftest import PYTHON, TEST_PASSWORD, WorkerProcess, wait_for, worker_env
from .test_release_workflow import Person, Server, check_pages, needs_browser
from .validation_support import TEST_SOURCE, Engine

FOLDER = os.environ.get("SENTINEL_TEST_SANDBOX_DIR", "")
pytestmark = [
    pytest.mark.integration,
    pytest.mark.usefixtures("ready"),
    pytest.mark.skipif(os.name != "nt" or not FOLDER, reason="needs the installed tools (SENTINEL_TEST_SANDBOX_DIR)"),
]
ready = findings.ready
DEMOS = REPO_ROOT / "fixtures" / "validation"
ENV = {
    "SENTINEL_SANDBOX_RUNTIME": "appcontainer",
    "SENTINEL_SANDBOX_DIR": FOLDER,
    "SENTINEL_WORKER_QUEUES": '["core","ingest","ai","maintenance","exec"]',
}


@pytest.fixture
def analyst(settings: Settings, tmp_path: Path, make_user: Callable[[str], str]) -> Iterator[Person]:
    """A signed-in analyst; the API and a worker that may use the sandbox run as own processes."""
    env = worker_env(settings) | ENV | {"SENTINEL_RATE_LIMIT_PER_MINUTE": "10000"}
    server = Server(env, tmp_path / "api.log")
    log = tmp_path / "worker.log"
    with log.open("wb") as handle:
        process = subprocess.Popen(
            [PYTHON, "-m", "sentinel.worker", "--name", "tools"], cwd=BACKEND_ROOT, env=env, stdout=handle,
            stderr=subprocess.STDOUT,
        )  # fmt: skip
    try:
        yield Person(server.base, make_user("analyst"))
    finally:
        WorkerProcess(process, log).kill()
        server.stop()


def runner(settings: Settings) -> AppContainerRunner:
    changed = settings.model_copy(update={"sandbox_runtime": "appcontainer", "sandbox_dir": Path(FOLDER)})
    built = build_sandbox_runner(changed)
    assert isinstance(built, AppContainerRunner)
    return built


def upload(user: Person, files: dict[str, str], version: str | None = "0.8.30") -> tuple[str, str]:
    contract = user.post("/contracts", {"chain_id": 11155111, "address": "0x" + uuid.uuid4().hex + "00000000"})["id"]
    body: dict[str, Any] = {
        "files": [{"path": path, "content": content} for path, content in files.items()],
        "attestation": "written for this repository, MIT",
    }
    if version:
        body["compiler_version"] = version
    return contract, user.post(f"/contracts/{contract}/sources", body)["snapshot"]["id"]


def analyse(user: Person, snapshot: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """(job, run) of one Slither request."""
    asked = user.post(f"/snapshots/{snapshot}/analyses", {"engine": "slither"})
    assert asked["unavailable_run"] is None, asked["unavailable_run"]
    job = user.finished(asked["job"]["id"])
    runs = [r for r in user.get(f"/snapshots/{snapshot}/tool-runs") if r["tool"] == SLITHER]
    return job, runs[0]


def test_the_tools_are_the_pinned_ones(settings: Settings) -> None:
    sandbox = runner(settings)
    assert sandbox.runtime_status().available, sandbox.runtime_status().reason
    assert [sandbox.installed(name) for name in ("solc", "slither", "forge")] == ["0.8.30", "0.11.6", "1.10.1"]
    assert detect_slither(sandbox) == "0.11.6"
    shown = {s.id: s.status.value for s in engine_statuses(sandbox)}
    assert {shown[name] for name in ("slither", "solc", "forge")} == {"AVAILABLE"}
    assert not {name for name, status in shown.items() if status == "AVAILABLE"} - {
        "slither", "solc", "forge", "sentinel-lexical",
    }  # fmt: skip


@pytest.mark.parametrize(
    ("folder", "expected"), [("vault", {"reentrancy-eth"}), ("wallet", {"tx-origin", "arbitrary-send-eth"})]
)
def test_slither_finds_the_known_weakness_and_the_result_is_traceable(
    analyst: Person, settings: Settings, folder: str, expected: set[str]
) -> None:
    source = (DEMOS / folder / "Vulnerable.sol").read_text(encoding="utf-8")
    contract, snapshot = upload(analyst, {"src/Demo.sol": source})
    job, run = analyse(analyst, snapshot)
    assert job["state"] == "SUCCEEDED", job
    assert (run["status"], run["isolation"], run["tool_version"]) == ("COMPLETED", "appcontainer", "0.11.6")
    assert run["image_digest"] == runner(settings).image_digest(SLITHER)
    warnings = analyst.get(f"/tool-runs/{run['id']}/warnings", limit=100)["items"]
    assert expected <= {w["detector_id"] for w in warnings}
    assert {w["assessment"] for w in warnings} == {"unvalidated_tool_warning"}
    raw = analyst.http.get(f"/api/v1/tool-runs/{run['id']}/raw").json()
    assert raw["success"] is True and len(raw["results"]["detectors"]) == len(warnings)

    def from_slither() -> Any:
        found = [f["finding"] for f in analyst.get("/findings", contract_id=contract)["items"]]
        details = [analyst.get(f"/findings/{f['id']}") for f in found]
        return [d for d in details if run["id"] in {s["run"]["id"] for s in d["sources"]}]

    shown = wait_for(from_slither, timeout=60)
    assert {d["finding"]["validation_state"] for d in shown} == {"NOT_VALIDATED"}

    again, _ = analyse(analyst, snapshot)  # the same tools over the same files are not run twice
    assert (again["result"]["output"]["reused"], again["result"]["output"]["tool_run_id"]) == (True, run["id"])


@pytest.mark.parametrize("version", ["v0.8.20+commit.a1b79de6", None])
def test_a_source_gets_its_own_compiler(analyst: Person, settings: Settings, version: str | None) -> None:
    if not (runner(settings).toolchain.tools / solc_tool("0.8.20")).is_dir():
        pytest.skip("needs Demo.cmd -Compiler 0.8.20")
    text = (DEMOS / "vault" / "Vulnerable.sol").read_text(encoding="utf-8")
    source = text.replace("pragma solidity 0.8.30;", "pragma solidity 0.8.20;")
    job, run = analyse(analyst, upload(analyst, {"src/Demo.sol": source}, version)[1])
    assert (job["state"], run["status"]) == ("SUCCEEDED", "COMPLETED"), run["status_reason"]
    assert run["image_digest"] == runner(settings).image_digest("slither-0.8.20")
    assert "/tools/solc-0.8.20/solc.exe" in run["argv"]
    warnings = analyst.get(f"/tool-runs/{run['id']}/warnings", limit=100)["items"]
    assert "reentrancy-eth" in {w["detector_id"] for w in warnings}


def test_slither_works_with_every_installed_release(settings: Settings, tmp_path: Path) -> None:
    """Straight through the runner; the compiler itself would refuse a source that names another release."""
    sandbox = runner(settings)
    installed = [r for r in approved_compilers() if (sandbox.toolchain.tools / solc_tool(r)).is_dir()]
    text = (DEMOS / "vault" / "Vulnerable.sol").read_text(encoding="utf-8")
    assert "pragma solidity 0.8.30;" in text

    def checks(release: str) -> set[str]:
        folder, command = tmp_path / release, slither_command(release)
        folder.mkdir()
        write_input({"A.sol": text.replace("pragma solidity 0.8.30;", f"pragma solidity {release};")}, {}, folder)
        digest = sandbox.image_digest(command[0])
        spec = SandboxSpec(profile_id="analyze", image_digest=digest, argv=command, **LIMITS)
        done = sandbox.run(spec, ArgvProfile.exact("analyze", command), input_dir=folder)
        assert done.exit_code == 0 and done.network_isolated, (release, done.stdout[-400:])
        return {w["check"] for w in json.loads(done.stdout)["results"]["detectors"]}

    with ThreadPoolExecutor(4) as pool:
        for release, found in zip(installed, pool.map(checks, installed), strict=True):
            assert "reentrancy-eth" in found, release


def test_slither_failures_are_not_clean_results(analyst: Person) -> None:
    broken = {"A.sol": "pragma solidity 0.8.30; contract A { uint x = ; }"}
    missing = {"A.sol": 'pragma solidity 0.8.30; import "./B.sol"; contract A {}'}
    older = {"A.sol": "pragma solidity 0.7.6; contract A {}"}
    for files, version, reason in (
        (broken, "0.8.30", "Expected primary expression"), (missing, "0.8.30", "Slither:"),
        (older, "0.8.30", "different compiler version"),
    ):  # fmt: skip
        job, run = analyse(analyst, upload(analyst, files, version)[1])
        assert (job["state"], run["status"], run["finding_count"]) == ("FAILED", "FAILED", 0), job
        assert reason in run["status_reason"], run["status_reason"]
    blocked: list[tuple[str | None, str]] = [("0.7.6", "with solc 0.7.6"), (None, "no compiler fits all pragma lines")]
    for recorded, reason in blocked:
        _, snapshot = upload(analyst, older, recorded)
        refused = analyst.post(f"/snapshots/{snapshot}/analyses", {"engine": "slither"})
        assert (refused["job"]["state"], refused["unavailable_run"]["status"]) == ("BLOCKED", "TOOL_UNAVAILABLE")
        assert reason in refused["unavailable_run"]["status_reason"]


def test_all_demonstrations_give_the_expected_result(analyst: Person, settings: Settings) -> None:
    demos = load_fixtures(settings.validation_fixtures_dir)
    assert len(demos) == 12
    asked = {name: analyst.post("/validation-runs", {"kind": "fixture", "fixture_id": name}) for name in demos}
    for name, demo in demos.items():
        job = analyst.finished(asked[name]["job_id"])
        assert job["state"] == "SUCCEEDED", job
        run = analyst.get(f"/validation-runs/{asked[name]['id']}")
        run = run.get("run", run)
        assert (run["result"], run["isolation"]) == (demo.spec.expected_result, "appcontainer"), run["result_reason"]
        assert run["framework_version"].startswith("1.10.1") and run["broadcast"] is False
        evidence = analyst.http.get(f"/api/v1/validation-runs/{run['id']}/evidence").json()
        text = json.dumps(evidence)
        assert run["image_digest"] in text and '"network_isolation_confirmed": true' in text and "solc.cmd" in text
        for private in (str(Path.home()), FOLDER, str(REPO_ROOT)):
            assert json.dumps(private)[1:-1] not in text


def test_a_permitted_target_is_still_not_executed(
    analyst: Person, factory: sessionmaker[Session], settings: Settings
) -> None:
    source = (DEMOS / "wallet" / "Vulnerable.sol").read_text(encoding="utf-8")
    contract, _ = upload(analyst, {"src/Demo.sol": source})
    found = wait_for(lambda: analyst.get("/findings", contract_id=contract)["items"], timeout=60)
    finding = found[0]["finding"]["id"]
    Engine(factory, settings, analyst.name).allow(finding)
    run = analyst.post("/validation-runs", {
        "kind": "target", "finding_id": finding, "statement": "synthetic", "preconditions": ["synthetic"],
        "test_source": TEST_SOURCE.replace("target/Risky.sol", "target/src/Demo.sol"),
    })  # fmt: skip
    assert (run["result"], run["scope_result"], run["started_at"]) == ("BLOCKED", "IN_SCOPE", None)
    assert "only the demonstration contracts" in run["result_reason"]


@needs_browser
def test_the_interface_says_what_runs_and_what_does_not(analyst: Person, make_user: Callable[[str], str]) -> None:
    source = (DEMOS / "vault" / "Vulnerable.sol").read_text(encoding="utf-8")
    contract, snapshot = upload(analyst, {"src/Demo.sol": source})
    _, run = analyse(analyst, snapshot)
    found = wait_for(lambda: analyst.get("/findings", contract_id=contract)["items"], timeout=60)
    demo = analyst.post("/validation-runs", {"kind": "fixture", "fixture_id": "reentrancy-vulnerable"})
    analyst.finished(demo["job_id"])
    pages = {
        "/limits": "Runs only the demonstration contracts of this project.",
        "/validation-runs": "No finding can be confirmed on this host.",
        f"/validation-runs/{demo['id']}": "Reproduced in a local test",
        f"/analysis-runs/{run['id']}": "Windows AppContainer",
        f"/findings/{found[0]['finding']['id']}": "Tests of findings are blocked on this host",
        f"/contracts/{contract}/snapshots/{snapshot}": "slither",
    }
    check_pages({
        "base": str(analyst.http.base_url).rstrip("/"), "username": make_user("admin"), "password": TEST_PASSWORD,
        "pages": [{"path": path, "text": shown} for path, shown in pages.items()],
    })  # fmt: skip


def test_the_demo_shows_real_results_and_stops_at_a_wrong_one(
    settings: Settings, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    demo_command.run_demo(runner(settings), DEMOS)
    shown = capsys.readouterr().out
    assert "reentrancy-eth" in shown and "refused  use the network" in shown
    assert shown.count("the attack worked") == shown.count("the attack failed") == len(demo_command.PAIRS)

    monkeypatch.setattr(demo_command, "parse_slither", lambda *_: ParsedOutput(warnings=[], problems=[]))
    with pytest.raises(SentinelError, match="did not report"):
        demo_command.run_demo(runner(settings), DEMOS)
