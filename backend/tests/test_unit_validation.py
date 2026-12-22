"""Validation engine without a database: fixtures, test projects, commands, parser, verdicts, cleanup.

No contract is compiled or executed here (see ``test_real_tools.py``). Runner output is synthetic except where the text
says that it was recorded.
"""

from __future__ import annotations

import dataclasses
import json
import os
import shutil
import subprocess
import tempfile
import tomllib
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import VALIDATION_RESULTS, ValidationRun
from sentinel.jobs.context import JobAbortedError
from sentinel.jobs.types import get_job_type
from sentinel.jobs.validation import job_output
from sentinel.sandbox import DisabledSandboxRunner, SandboxSpec
from sentinel.sandbox.argv import validate_argv
from sentinel.validation.evidence import LIVE_TARGET, conclusions
from sentinel.validation.execution import LIMITS, OWNED_ONLY, TMP_PREFIX, execute, framework_health, sweep_leftovers
from sentinel.validation.fixtures import load_fixtures
from sentinel.validation.framework import FOUNDRY, Verdict, interpret, stopped
from sentinel.validation.project import (
    CONFIG_PATH,
    TEST_PATH,
    Project,
    check_test,
    load_project,
    target_project,
    write_project,
)

from .validation_support import (
    DIGEST,
    MARKER,
    NOT_SHOWN,
    SHOWN,
    SUITE,
    TEST_SOURCE,
    VERSION,
    ScriptedRunner,
    case,
    failing,
    forge,
    result,
    scripted,
)

FIXTURES = Settings(_env_file=None, database_url="postgresql://u:p@127.0.0.1/d").validation_fixtures_dir
RISKY = {"Risky.sol": "pragma solidity ^0.8.20; contract Risky {}"}


def target(sources: dict[str, str] | None = None, test: str = TEST_SOURCE, **kw: Any) -> Project:
    values: dict[str, Any] = {"compiler_version": "v0.8.24+commit.e11b9ed9", "settings": {}, **kw}
    return target_project(sources or RISKY, test, **values)


def config(project: Project) -> dict[str, Any]:
    return dict(tomllib.loads(project.files[CONFIG_PATH])["profile"]["default"])


# --- owned fixtures -------------------------------------------------------------------------------------------------


def test_every_weakness_has_a_safe_variant_under_the_same_test() -> None:
    loaded = load_fixtures(FIXTURES)
    names = {i.rsplit("-", 1)[0] for i in loaded}
    assert names == {"reentrancy", "access-control", "tx-origin", "fee-unit", "fee-minimum", "price-source"}
    assert len(loaded) == 2 * len(names)
    for name in names:
        bad, good = loaded[f"{name}-vulnerable"], loaded[f"{name}-safe"]
        assert (bad.spec.expected_result, good.spec.expected_result) == ("REPRODUCED_LOCALLY", "NOT_REPRODUCED")
        assert bad.project.files[TEST_PATH] == good.project.files[TEST_PATH]  # regression: same test, other code
        assert bad.project.files != good.project.files and bad.sha256 != good.sha256
        assert bad.spec.statement == good.spec.statement
        assert "deliberate mistake" in "".join(bad.project.files.values())
        assert "deliberate mistake" not in "".join(good.project.files.values())


@pytest.mark.parametrize("damage", ["changed", "missing", "unlisted", "wrong_expectation", "escape", "not_yaml"])
def test_a_fixture_set_that_is_not_the_reviewed_one_is_refused(tmp_path: Path, damage: str) -> None:
    root = tmp_path / "validation"
    shutil.copytree(FIXTURES, root)
    manifest = root / "manifest.yaml"
    if damage == "changed":
        (root / "vault" / "Safe.sol").write_bytes((root / "vault" / "Safe.sol").read_bytes() + b"\n")
    elif damage == "missing":
        (root / "vault" / "Safe.sol").unlink()
    elif damage == "unlisted":
        (root / "vault" / "Extra.sol").write_text("contract Extra {}", "utf-8")
    elif damage == "not_yaml":
        manifest.write_text("{", "utf-8")
    else:
        data = yaml.safe_load(manifest.read_text("utf-8"))
        if damage == "wrong_expectation":
            data["fixtures"][1]["expected_result"] = "REPRODUCED_LOCALLY"
        else:
            data["fixtures"][0]["files"][0]["source"] = "../vault/Vulnerable.sol"
        manifest.write_text(yaml.safe_dump(data), "utf-8")
    with pytest.raises(SentinelError, match="not usable"):
        load_fixtures(root)


# --- test projects --------------------------------------------------------------------------------------------------


def test_the_configuration_is_written_by_sentinel_and_denies_host_and_network() -> None:
    projects = [f.project for f in load_fixtures(FIXTURES).values()] + [target()]
    for project in projects:
        values = config(project)
        assert values["ffi"] is False and values["fs_permissions"] == []
        assert values["offline"] is True and values["auto_detect_solc"] is False
        assert values["libs"] == [] and values["solc"] == project.compiler_version
        assert values["out"].startswith("/work/") and values["cache_path"].startswith("/work/")
        assert not {"rpc_endpoints", "eth_rpc_url", "fork_url"} & set(values)


def test_a_target_brings_source_only_never_its_own_settings() -> None:
    hostile = {
        "optimizer": {"enabled": True, "runs": 999}, "viaIR": True, "evmVersion": "paris",
        "remappings": ["@lib/=node_modules/lib/"], "ffi": True, "fs_permissions": [{"access": "read", "path": "/"}],
        "libraries": {"x": {"y": "0x00"}},
    }  # fmt: skip
    sources = {**RISKY, "foundry.toml": "ffi = true", "src/A.sol": "", "node_modules/lib/B.sol": ""}
    project = target(sources, settings=hostile)
    values = config(project)
    assert values["ffi"] is False and values["fs_permissions"] == [] and "libraries" not in values
    assert (values["optimizer"], values["optimizer_runs"], values["via_ir"]) == (True, 999, True)
    assert values["evm_version"] == "paris" and values["src"] == "target"
    assert values["remappings"] == [
        "@lib/=target/node_modules/lib/", "node_modules/=target/node_modules/", "src/=target/src/",
    ]  # fmt: skip
    assert project.files["target/foundry.toml"] == "ffi = true"  # plain data below target/, not the configuration
    assert {"target/Risky.sol", TEST_PATH, CONFIG_PATH} <= set(project.files)


def test_odd_compiler_settings_are_dropped() -> None:
    odd = {"optimizer": {"enabled": True, "runs": True}, "viaIR": "yes", "evmVersion": 'x"\nffi = true'}
    assert not {"optimizer_runs", "via_ir", "evm_version"} & set(config(target(settings=odd)))


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"compiler_version": None}, "no exact compiler release"),
        ({"compiler_version": "^0.8.0"}, "no exact compiler release"),
        ({"compiler_version": '0.8.1"\nffi = true'}, "no exact compiler release"),
        ({"settings": {"remappings": ["ctx:@a/=b/"]}}, "not supported"),
        ({"settings": {"remappings": ["@a/=../../etc/"]}}, "escapes"),
        ({"settings": {"remappings": ["nonsense"]}}, "not supported"),
        ({"test": TEST_SOURCE.replace("target/Risky.sol", "forge-std/Test.sol")}, "not part of the project"),
        ({"test": TEST_SOURCE.replace("target/Risky.sol", "../../secret.sol")}, "not part of the project"),
        ({"test": TEST_SOURCE.replace("test_claim", "test_other")}, "must contain"),
        ({"test": TEST_SOURCE.replace("test_preconditions", "test_other")}, "must contain"),
        ({"test": TEST_SOURCE.replace("ClaimTest", "Other")}, "must contain"),
        ({"test": TEST_SOURCE.replace(f'"{MARKER}"', '"no"') + f'// "{MARKER}"'}, "must contain"),  # only a comment
        ({"test": TEST_SOURCE + "\x00"}, "plain text"),
        ({"test": TEST_SOURCE + "\ud800"}, "plain text"),
        ({"test": TEST_SOURCE + " " * 70_000}, "larger"),
        ({"sources": {"Risky.sol": "x" * (13 * 1024 * 1024)}}, "larger"),
    ],
)  # fmt: skip
def test_unusable_target_projects_are_refused(change: dict[str, Any], message: str) -> None:
    with pytest.raises(SentinelError, match=message) as caught:
        target(**change)
    assert caught.value.error_class == ErrorClass.INVALID_INPUT


@pytest.mark.parametrize(
    "line",
    [
        "vm.ffi(args);", "vm.createSelectFork(url);", "vm.createFork(x);", "vm.rpc(a, b);", 'string u = "https://x";',
        "vm.startBroadcast();", 'vm.envString("KEY");', 'vm.readFile("/etc/passwd");', "vm.writeFile(a, b);",
        "vm.deriveKey(m, 0);", "/// forge-config: default.ffi = true", "uint256 privateKey = 1;",
    ],
)  # fmt: skip
def test_a_test_may_not_ask_for_host_network_or_keys(line: str) -> None:
    with pytest.raises(SentinelError, match="may not do"):
        check_test(TEST_SOURCE + line)


def test_a_project_is_one_hashable_document() -> None:
    project = target()
    again = load_project(project.document())
    assert again == project and again.document() == project.document()
    assert {h["path"] for h in project.file_hashes()} == set(project.files)
    with pytest.raises(SentinelError, match="unknown format"):
        load_project(b'{"schema": "other"}')


@pytest.mark.parametrize("name", ["../outside.sol", "/etc/x", "C:/x", "a/../../x"])
def test_project_files_never_leave_the_input_directory(tmp_path: Path, name: str) -> None:
    with pytest.raises(SentinelError):
        write_project(Project({name: "x"}, "0.8.30"), tmp_path / "in")
    assert not (tmp_path / "outside.sol").exists()


@pytest.mark.skipif(os.name != "nt", reason="case-insensitive file system")
def test_files_that_differ_only_in_case_are_refused(tmp_path: Path) -> None:
    with pytest.raises(SentinelError, match="only in case"):
        write_project(Project({"target/A.sol": "1", "target/a.sol": "2"}, "0.8.30"), tmp_path)


# --- commands and parser --------------------------------------------------------------------------------------------


def test_commands_are_constants_that_cannot_reach_a_live_chain() -> None:
    for command in (FOUNDRY.version_command, FOUNDRY.test_command):
        validate_argv(command.profile, command.argv)
        text = " ".join(command.argv)
        for word in ("broadcast", "fork", "rpc", "ffi", "private", "http", "script", "send", "cast", "key"):
            assert word not in text
    assert FOUNDRY.test_command.argv[:2] == ("forge", "test") and "--offline" in FOUNDRY.test_command.argv


@pytest.mark.parametrize(
    "extra",
    [("--fork-url", "http://127.0.0.1"), ("--broadcast",), ("--ffi",), ("-vvvv",), ("--private-key", "0x1"), ("",)],
)
def test_no_argument_can_be_added_or_changed(extra: tuple[str, ...]) -> None:
    command = FOUNDRY.test_command
    with pytest.raises(SentinelError):
        validate_argv(command.profile, (*command.argv, *extra))
    for position in range(len(command.argv)):
        changed = [*command.argv]
        changed[position] = extra[0] or "x"
        with pytest.raises(SentinelError):
            validate_argv(command.profile, changed)


def test_the_sandbox_interface_has_no_network_option() -> None:
    values = {"profile_id": "validate", "image_digest": DIGEST, "argv": ("forge",), **LIMITS.as_dict()}
    assert SandboxSpec.model_validate(values).network == "none"
    for bad in ({"network": "host"}, {"image_digest": "latest"}, {"privileged": True}):
        with pytest.raises(ValueError, match="validation error"):
            SandboxSpec.model_validate({**values, **bad})


@pytest.mark.parametrize("text", [VERSION, VERSION.replace(b"1.10.1", b"1.10.1-stable")])
def test_the_pinned_release_is_accepted(text: bytes) -> None:
    assert FOUNDRY.check_version(text).startswith("1.10.1")


@pytest.mark.parametrize("text", [b"", b"1.10.1", b"Version: 1.10.10", b"Version: 1.10.1-nightly", b"Version: 1.9.0"])
def test_any_other_version_is_refused(text: bytes) -> None:
    with pytest.raises(SentinelError) as caught:
        FOUNDRY.check_version(text)
    assert caught.value.error_class == ErrorClass.TOOL_UNAVAILABLE


@pytest.mark.parametrize(
    "output",
    [
        b"", b"Compiler run failed", b"[]", b"{}", b"null", b"[" * 100_000,
        json.dumps({"other:ClaimTest": {"test_results": {"test_claim()": case()}}}).encode(),
        json.dumps({SUITE: {"test_results": {}}}).encode(),
        json.dumps({SUITE: []}).encode(),
        json.dumps({SUITE: {"test_results": {"test_claim()": {"status": "success"}}}}).encode(),
        json.dumps({SUITE: {"test_results": {"test_claim()": "Success"}}}).encode(),
        json.dumps({SUITE: {"test_results": {"a": case()}}, "x:Y": {"test_results": {}}}).encode(),
    ],
)  # fmt: skip
def test_output_that_is_not_the_expected_suite_is_refused(output: bytes) -> None:
    with pytest.raises(SentinelError) as caught:
        FOUNDRY.parse(output)
    assert caught.value.error_class == ErrorClass.INVALID_RESPONSE


@pytest.mark.parametrize(
    ("output", "exit_code", "expected"),
    [
        (SHOWN, 0, "REPRODUCED_LOCALLY"),
        (NOT_SHOWN, 1, "NOT_REPRODUCED"),
        (forge(case("Failure", f"revert: {MARKER}")), 1, "NOT_REPRODUCED"),
        (forge(case("Failure", "EvmError: Revert")), 1, "INCONCLUSIVE"),  # some other failure proves nothing
        (forge(case("Failure", f"not {MARKER}")), 1, "INCONCLUSIVE"),
        (forge(case("Failure")), 1, "INCONCLUSIVE"),
        (forge(case("Skipped")), 0, "INCONCLUSIVE"),
        (forge(case(), case("Failure", "not funded")), 1, "INCONCLUSIVE"),  # the claim alone is not enough
        (forge(case(), case("Skipped")), 0, "INCONCLUSIVE"),
        (json.dumps({SUITE: {"test_results": {"setUp()": case("Failure", "x")}}}).encode(), 1, "INCONCLUSIVE"),
        (json.dumps({SUITE: {"test_results": {"test_claim()": case()}}}).encode(), 0, "ERROR"),
        (forge(case(), test_more=case()), 0, "ERROR"),
        (SHOWN, 1, "ERROR"),  # exit code and report disagree
        (NOT_SHOWN, 0, "ERROR"),
        (SHOWN, 137, "ERROR"),
        (SHOWN, None, "ERROR"),
    ],
)
def test_what_a_report_means(output: bytes, exit_code: int | None, expected: str) -> None:
    assert interpret(FOUNDRY.parse(output), exit_code).result == expected


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        ({"network_isolated": False}, "ERROR"),
        ({"environment_removed": False}, "ERROR"),
        ({"cancelled": True}, "CANCELLED"),
        ({"timed_out": True}, "TIMED_OUT"),
        ({"output_truncated": True}, "ERROR"),
    ],
)
def test_a_run_without_confirmed_isolation_limits_or_cleanup_has_no_outcome(
    flags: dict[str, bool], expected: str
) -> None:
    ran = result(SHOWN, **flags)
    verdict = stopped(ran)
    assert verdict is not None and verdict.result == expected
    for runner in (ScriptedRunner(test=ran), ScriptedRunner(version=result(VERSION, **flags))):
        assert execute(target(), sandbox=runner, image_digest=DIGEST).verdict.result == expected


# --- execution ------------------------------------------------------------------------------------------------------


def test_this_host_executes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_: object, **__: object) -> None:
        raise AssertionError("a process was started")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    disabled = DisabledSandboxRunner(runtime="disabled", reason="no isolated tier")
    execution = execute(target(), sandbox=disabled, image_digest=DIGEST)
    assert execution.verdict.result == "BLOCKED" and "SANDBOX_UNAVAILABLE" in execution.verdict.reason
    assert execution.runs == [] and not execution.isolated and execution.framework_version is None
    health = framework_health(disabled, DIGEST)
    assert health["available"] is False and "no isolated tier" in health["reason"]


def on_this_computer(**changes: Any) -> ScriptedRunner:
    return ScriptedRunner(runtime="appcontainer", tools={"forge": "1.10.1", "solc": "0.8.30"}, **changes)


def test_the_appcontainer_executes_only_unchanged_demonstrations() -> None:
    owned = [f.project for f in load_fixtures(FIXTURES).values()]
    runner = on_this_computer()
    execution = execute(owned[0], sandbox=runner, image_digest=DIGEST, owned=owned)
    assert (execution.verdict.result, execution.isolation) == ("REPRODUCED_LOCALLY", "appcontainer")
    assert [s.env["FOUNDRY_SOLC"] for s in runner.specs] == ["/tools/foundry/solc.cmd"] * 2

    source = next(p for p in owned[0].files if p not in (TEST_PATH, CONFIG_PATH))
    strangers = [
        target(),
        *(dataclasses.replace(owned[0], files=owned[0].files | {path: owned[0].files[path] + " "})
          for path in (source, TEST_PATH, CONFIG_PATH)),
        dataclasses.replace(owned[0], files=owned[0].files | {"src/More.sol": "contract More {}"}),
    ]  # fmt: skip
    for project in strangers:
        runner = on_this_computer()
        refused = execute(project, sandbox=runner, image_digest=DIGEST, owned=owned)
        assert refused.verdict.result == "BLOCKED" and OWNED_ONLY in refused.verdict.reason and runner.specs == []
    forgotten = execute(owned[0], sandbox=on_this_computer(), image_digest=DIGEST)  # nothing is owned by default
    assert forgotten.verdict.result == "BLOCKED"


def test_the_appcontainer_needs_its_own_tools() -> None:
    owned = [f.project for f in load_fixtures(FIXTURES).values()]
    for tools, reason in (
        ({"forge": "1.10.1"}, "solc is not installed"),
        ({"solc": "0.8.30"}, "forge is not installed"),
        ({"forge": "1.10.1", "solc": "0.8.29"}, "needs solc 0.8.30; only solc 0.8.29 is approved"),
    ):
        runner = ScriptedRunner(runtime="appcontainer", tools=tools)
        execution = execute(owned[0], sandbox=runner, image_digest=DIGEST, owned=owned)
        assert execution.verdict.result == "BLOCKED" and reason in execution.verdict.reason and runner.specs == []
    health = framework_health(on_this_computer(), DIGEST)
    assert (health["available"], health["targets_available"]) == (True, False) and OWNED_ONLY in health[
        "targets_reason"
    ]


def test_recorded_reports_of_the_real_foundry_are_understood() -> None:
    folder = Path(__file__).parent / "fixtures" / "tool-output"
    for name, exit_code, expected in (("shown", 0, "REPRODUCED_LOCALLY"), ("not-shown", 1, "NOT_REPRODUCED")):
        output = (folder / f"forge-1.10.1-{name}.json").read_bytes()
        assert interpret(FOUNDRY.parse(output), exit_code).result == expected


def test_without_a_reviewed_image_nothing_runs() -> None:
    runner = ScriptedRunner()
    execution = execute(target(), sandbox=runner, image_digest=None)
    assert execution.verdict.result == "BLOCKED" and "TOOL_UNAVAILABLE" in execution.verdict.reason
    assert runner.specs == []
    assert framework_health(runner, None)["available"] is False


def test_the_runner_gets_the_project_the_limits_and_nothing_else() -> None:
    runner = scripted(NOT_SHOWN)
    project = target()
    execution = execute(project, sandbox=runner, image_digest=DIGEST)
    assert execution.verdict.result == "NOT_REPRODUCED" and execution.isolated
    assert runner.seen == project.files
    version, test = runner.specs
    assert runner.inputs[0] is None and version.timeout_s < test.timeout_s == LIMITS.timeout_s
    for spec in runner.specs:
        assert spec.image_digest == DIGEST and spec.network == "none" and spec.env == {}
        assert (spec.memory_mb, spec.cpus, spec.pids) == (LIMITS.memory_mb, LIMITS.cpus, LIMITS.pids)
    job = get_job_type("validation.run")
    assert job is not None and job.queue == "exec" and job.timeout_seconds > LIMITS.timeout_s


@pytest.mark.parametrize("runner", [scripted(SHOWN), failing(), ScriptedRunner(test=RuntimeError("secret detail"))])
def test_the_input_directory_is_always_removed(runner: ScriptedRunner) -> None:
    execution = execute(target(), sandbox=runner, image_digest=DIGEST)
    directory = runner.inputs[-1]
    assert directory is not None and directory.name.startswith(TMP_PREFIX) and not directory.exists()
    assert "secret detail" not in execution.verdict.reason
    if isinstance(runner.test, Exception):
        assert execution.verdict.result == "ERROR"


def test_a_wrong_version_or_a_failing_query_stops_before_the_test() -> None:
    for version in (result(b"Version: 1.9.0"), result(VERSION, 2)):
        runner = ScriptedRunner(version=version)
        execution = execute(target(), sandbox=runner, image_digest=DIGEST)
        assert execution.verdict.result in ("BLOCKED", "ERROR") and len(runner.specs) == 1


def test_cancellation_is_honoured_between_the_steps() -> None:
    for allowed in (0, 1):
        answers = iter([False] * allowed + [True])
        runner = ScriptedRunner()
        execution = execute(target(), sandbox=runner, image_digest=DIGEST, should_abort=lambda a=answers: next(a))  # type: ignore[misc]
        assert execution.verdict.result == "CANCELLED" and len(runner.specs) == allowed


def test_leftovers_of_a_dead_worker_are_removed_and_nothing_else(tmp_path: Path) -> None:
    old, young, other = tmp_path / f"{TMP_PREFIX}old", tmp_path / f"{TMP_PREFIX}new", tmp_path / "other"
    for directory in (old, young, other):
        (directory / "target").mkdir(parents=True)
    past = datetime.now(UTC).timestamp() - 7200
    for directory in (old, other):
        os.utime(directory, (past, past))
    assert sweep_leftovers(tmp_path, older_than_s=3600) == 1
    assert not old.exists() and young.exists() and other.exists()
    assert Path(tempfile.gettempdir()).exists()


# --- meaning --------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["fixture", "target"])
@pytest.mark.parametrize("outcome", [None, *VALIDATION_RESULTS])
def test_no_result_says_anything_about_a_live_target(kind: str, outcome: str | None) -> None:
    run = ValidationRun(subject_kind=kind, fixture_id="f-safe", snapshot_id=uuid.uuid4(), statement="the claim")
    proves, limits = conclusions(run, outcome)
    assert LIVE_TARGET == "NOT_ASSESSED"
    assert any("live deployment" in line for line in limits) and any("severe" in line for line in limits)
    assert "exploit" not in proves.lower() and "confirmed" not in proves.lower()
    if outcome in ("REPRODUCED_LOCALLY", "NOT_REPRODUCED"):
        assert proves.startswith("In a local, isolated chain") and "the claim" in proves
    else:
        assert proves.startswith("Nothing")
    if kind == "fixture":
        assert any("only the demonstration" in line for line in limits)
    if outcome == "NOT_REPRODUCED":
        assert any("the code is safe" in line for line in limits)


def test_the_vocabulary_cannot_express_live_exploitability() -> None:
    for word in VALIDATION_RESULTS:
        assert not {"LIVE", "EXPLOITABLE", "CONFIRMED", "VERIFIED"} & set(word.split("_"))


def test_only_an_answer_is_a_successful_job() -> None:
    run_id = uuid.uuid4()
    done = job_output(run_id, Verdict("NOT_REPRODUCED", "r"))
    assert done["result"] == "NOT_REPRODUCED" and done["live_target"] == LIVE_TARGET
    with pytest.raises(JobAbortedError):
        job_output(run_id, Verdict("CANCELLED", ""))
    for verdict, error in (
        (Verdict("ERROR", "x"), ErrorClass.PERMANENT),
        (Verdict("TIMED_OUT", "x"), ErrorClass.PERMANENT),
        (Verdict("BLOCKED", "SANDBOX_UNAVAILABLE: x"), ErrorClass.SANDBOX_UNAVAILABLE),
        (Verdict("BLOCKED", "SCOPE_BLOCKED: STALE: x"), ErrorClass.SCOPE_BLOCKED),
    ):
        with pytest.raises(SentinelError) as caught:
            job_output(run_id, verdict)
        assert caught.value.error_class == error
