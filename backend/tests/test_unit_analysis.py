"""Unit tests: the limited process with real limits, its access block, adapters and engine health.

Slither itself does not run here (see ``test_real_tools.py``). ``fixtures/tool-output`` holds its recorded real output.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from sentinel.analysis.adapters import (
    SLITHER_COMMAND,
    SLITHER_VERSION,
    detect_slither,
    excerpt,
    fingerprint,
    parse_lexical,
    parse_slither,
    slither_command,
    slither_error,
)
from sentinel.analysis.compilers import choose, number, recorded
from sentinel.analysis.external import command_for, not_runnable, write_input
from sentinel.analysis.lexical import ENGINE_VERSION, scan
from sentinel.analysis.process import Limits, ProcessResult, run_python
from sentinel.analysis.service import CHILD_CODE, engine_health
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.platform import IS_WINDOWS
from sentinel.db.models import SourceSnapshot
from sentinel.sandbox.argv import ArgvProfile, validate_argv
from sentinel.sandbox.runner import DisabledSandboxRunner
from sentinel.sandbox.toolchain import approved_compilers

from .validation_support import ScriptedRunner, result

FIXTURES = Path(__file__).parent / "fixtures" / "solidity"
OUTPUT = Path(__file__).parent / "fixtures" / "tool-output"
DISABLED = DisabledSandboxRunner(runtime="disabled", reason="windows tier")
windows_only = pytest.mark.skipif(not IS_WINDOWS, reason="the limited process uses Windows Job Objects")


# --- limited process: every limit is exercised with a real child process ----------------------------------------


@windows_only
@pytest.mark.parametrize(
    ("code", "limits", "check"),
    [
        ("import time; time.sleep(30)", Limits(wall_seconds=0.5), lambda r: r.timed_out and r.duration_ms < 5000),
        ("exec('while True: pass')", Limits(cpu_seconds=1, wall_seconds=30),
         lambda r: r.timed_out and r.duration_ms < 25_000),
        ("b = bytearray(400 * 1024 * 1024); print('allocated')", Limits(memory_mb=128),
         lambda r: r.exit_code != 0 and b"allocated" not in r.stdout),
        ("import subprocess; subprocess.run([sys.executable, '-V'])", Limits(), lambda r: r.exit_code != 0),
        ("exec('while True: sys.stdout.write(chr(120) * 65536)')", Limits(output_bytes=1_000_000),
         lambda r: r.output_truncated and len(r.stdout) == 1_000_000),
    ],
    ids=["wall-clock", "cpu", "memory", "child-process", "output"],
)  # fmt: skip
def test_limits_are_enforced(code: str, limits: Limits, check: Any) -> None:
    assert check(run_python(code, b"", limits))


@windows_only
def test_running_analysis_can_be_cancelled() -> None:
    started = time.monotonic()
    result = run_python("import time; time.sleep(30)", b"", Limits(), should_abort=lambda: True)
    assert result.cancelled and not result.timed_out and time.monotonic() - started < 10


@windows_only
def test_child_sees_no_credentials_and_an_empty_directory(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_SECRET__PROBE", "must-not-leak")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "must-not-leak")
    result = run_python("import os; print(sorted(os.environ), os.listdir('.'))", b"", Limits())
    assert result.exit_code == 0 and b"must-not-leak" not in result.stdout
    assert b"SENTINEL" not in result.stdout and result.stdout.strip().endswith(b"[]")


@windows_only
@pytest.mark.parametrize(
    "attempt",
    [
        f"open({str(Path(__file__))!r})",
        "socket.create_connection(('127.0.0.1', 5432), 1)",
        "os.listdir('C:/')",
        "os.system('ver')",
        "ctypes.WinDLL('kernel32')",
        "__import__('sqlite3')",
    ],
)
def test_locked_down_child_cannot_reach_files_network_or_processes(attempt: str) -> None:
    code = (
        f"import ctypes, os, socket; from sentinel.analysis.child import lock_down; lock_down(); {attempt}; print('in')"
    )
    result = run_python(code, b"", Limits())
    assert result.exit_code != 0 and b"in" not in result.stdout and b"is blocked" in result.stderr


def _analyze(files: dict[str, str]) -> tuple[ProcessResult, dict[str, Any]]:
    result = run_python(CHILD_CODE, json.dumps({"op": "analyze", "files": sorted(files.items())}).encode(), Limits())
    return result, json.loads(result.stdout)


@windows_only
def test_real_output_for_the_safe_and_the_risky_fixture() -> None:
    files = {name: (FIXTURES / name).read_text("utf-8") for name in ("Safe.sol", "Risky.sol")}
    result, _ = _analyze(files)
    parsed = parse_lexical(result.stdout, set(files))
    found = {(w.locations[0]["path"], w.detector_id, w.locations[0]["line_start"]) for w in parsed.warnings}
    assert found == {
        ("Risky.sol", "floating-pragma", 3),
        ("Risky.sol", "tx-origin", 9),
        ("Risky.sol", "low-level-call", 10),
        ("Risky.sol", "delegatecall", 15),
        ("Risky.sol", "block-timestamp", 16),
    }  # nothing for Safe.sol
    assert parsed.problems == []
    assert {(w.tool_severity, w.tool_confidence) for w in parsed.warnings} == {("informational", "low")}
    origin = next(w for w in parsed.warnings if w.detector_id == "tx-origin")
    assert excerpt(files, origin.locations).strip() == 'require(tx.origin == owner, "not owner");'


@windows_only
def test_hostile_source_is_data_for_the_child() -> None:
    files = {"a.sol": '"}; import os; os.system("calc") // \u202e \ud7ff\n' + "unchecked { tx.origin; }\n" * 10_000}
    result, document = _analyze(files)
    assert result.exit_code == 0 and document["truncated"] is True  # bounded number of observations
    assert parse_lexical(result.stdout, set(files)).problems


def test_line_numbers_are_right_at_every_position() -> None:
    report = scan("tx.origin\n\ntx.origin tx.origin\n  tx.origin")
    assert [o.line for o in report.observations] == [1, 3, 3, 4]


# --- adapters ----------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"[]",
        b"{}",
        b'{"engine": "other", "engine_version": "2", "files": []}',
        json.dumps({"engine": "sentinel-lexical", "engine_version": ENGINE_VERSION}).encode(),
        json.dumps({"engine": "sentinel-lexical", "engine_version": ENGINE_VERSION,
                    "files": [{"path": "invented.sol", "observations": []}]}).encode(),
    ],
)  # fmt: skip
def test_unusable_output_raises_instead_of_becoming_an_empty_result(data: bytes) -> None:
    with pytest.raises(SentinelError) as exc:
        parse_lexical(data, {"a.sol"})
    assert exc.value.error_class is ErrorClass.INVALID_RESPONSE


def _slither(detectors: Any, **extra: Any) -> bytes:
    return json.dumps({"success": True, "error": None, "results": {"detectors": detectors}, **extra}).encode()


def _entry(**over: Any) -> dict[str, Any]:
    element = {"type": "function", "name": "drain",
               "source_mapping": {"filename_absolute": "/input/src/Risky.sol", "lines": [8, 9, 10]}}  # fmt: skip
    return {"check": "tx-origin", "impact": "Medium", "confidence": "Medium", "description": "uses tx.origin",
            "elements": [element], **over}  # fmt: skip


def test_slither_document_is_normalized_with_the_severity_it_states() -> None:
    parsed = parse_slither(_slither([_entry()]), {"Risky.sol"})
    (warning,) = parsed.warnings
    assert (warning.detector_id, warning.tool_severity, warning.tool_confidence) == ("tx-origin", "Medium", "Medium")
    assert warning.locations == [{"path": "Risky.sol", "line_start": 8, "line_end": 10}]
    assert parse_slither(_slither([]), {"Risky.sol"}).warnings == []


def test_slither_problems_are_reported_and_foreign_paths_dropped() -> None:
    outside = _entry()
    outside["elements"][0]["source_mapping"]["filename_absolute"] = "/etc/passwd"
    parsed = parse_slither(_slither([outside, _entry(check="<b>"), _entry(impact="Catastrophic"), "x"]), {"Risky.sol"})
    assert len(parsed.warnings) == 1 and parsed.warnings[0].locations == []
    assert len(parsed.problems) == 3
    for data in (b"Traceback", _slither([], success=False, error="solc not found"), _slither("none")):
        with pytest.raises(SentinelError) as exc:
            parse_slither(data, {"Risky.sol"})
        assert exc.value.error_class is ErrorClass.INVALID_RESPONSE


def test_a_recorded_document_of_slither_is_read() -> None:
    parsed = parse_slither((OUTPUT / "slither-0.11.6-wallet.json").read_bytes(), {"Vulnerable.sol"})
    assert parsed.problems == [] and all(w.locations[0]["path"] == "Vulnerable.sol" for w in parsed.warnings)
    assert sorted(w.detector_id for w in parsed.warnings) == [
        "arbitrary-send-eth", "low-level-calls", "missing-zero-check", "missing-zero-check", "tx-origin",
    ]  # fmt: skip
    clean = b'{"success": true, "error": null, "results": {}}'  # recorded as well: no key "detectors"
    assert parse_slither(clean, {"Vulnerable.sol"}).warnings == []
    failed = (OUTPUT / "slither-0.11.6-syntax-error.json").read_bytes()
    assert "Expected primary expression" in (slither_error(failed) or "")
    with pytest.raises(SentinelError):
        parse_slither(failed, {"A.sol"})


def test_only_the_pinned_slither_is_accepted() -> None:
    def runner(says: bytes, exit_code: int = 0) -> ScriptedRunner:
        class Slither(ScriptedRunner):
            def run(self, spec: Any, profile: Any, **_: Any) -> Any:
                validate_argv(profile, spec.argv)
                self.specs.append(spec)
                return result(says, exit_code)

        return Slither(tools={"slither": "0.11.6"})

    good = runner(b"0.11.6\r\n")
    assert detect_slither(good) == "0.11.6" and good.specs[0].argv == SLITHER_VERSION
    for bad in (runner(b"0.11.60"), runner(b""), runner(b"0.11.6", 1), ScriptedRunner()):
        with pytest.raises(SentinelError) as exc:
            detect_slither(bad)
        assert exc.value.error_class is ErrorClass.TOOL_UNAVAILABLE


@pytest.mark.parametrize("extra", ["--ignore-compile", "--print", "--solc-args", "--foundry-ignore"])
def test_no_argument_can_be_added_to_slither(extra: str) -> None:
    profile = ArgvProfile.exact("analyze", SLITHER_COMMAND)
    validate_argv(profile, SLITHER_COMMAND)
    with pytest.raises(SentinelError):
        validate_argv(profile, (*SLITHER_COMMAND, extra))


def test_the_input_of_slither_holds_the_files_and_only_known_settings(tmp_path: Path) -> None:
    settings = {"optimizer": {"enabled": True}, "outputSelection": {"*": {}}, "modelChecker": {"engine": "all"}}
    write_input({"src/A.sol": "contract A {}"}, settings, tmp_path)
    document = json.loads((tmp_path / "standard-input.json").read_text("utf-8"))
    assert document["settings"] == {"optimizer": {"enabled": True}}
    assert document["sources"] == {"src/A.sol": {"content": "contract A {}"}}
    assert (tmp_path / "src/src/A.sol").read_text("utf-8") == "contract A {}"
    for name in ("../A.sol", "C:/A.sol"):
        with pytest.raises(SentinelError):
            write_input({name: "x"}, {}, tmp_path / "other")


@pytest.mark.parametrize(
    ("language", "compiler", "tools", "reason"),
    [
        ("solidity", "0.8.30+commit.73712a01", {"slither": "0.11.6", "solc": "0.8.30"}, None),
        ("solidity", None, {"slither": "0.11.6", "solc": "0.8.30"}, None),  # the pragma of the source decides
        ("solidity", "v0.8.3+commit.8d00100c", {"slither": "0.11.6", "solc-0.8.3": "0.8.3"}, None),
        ("solidity", "0.8.3", {"slither": "0.11.6", "solc": "0.8.30"}, "solc-0.8.3 is not installed"),
        ("solidity", "0.7.6", {"slither": "0.11.6", "solc": "0.8.30"}, "Slither is approved for solc 0.8.0 to 0.8.39"),
        ("solidity", "0.8.30-nightly.2025.5.1", {"slither": "0.11.6", "solc": "0.8.30"}, "compiled with solc 0.8.30-n"),
        ("vyper", "0.4.0", {"slither": "0.11.6", "solc": "0.8.30"}, "Solidity source only"),
        ("solidity", "0.8.30", {"slither": "0.11.6"}, "solc is not installed"),
        ("solidity", "0.8.30", {"solc": "0.8.30"}, "slither is not installed"),
    ],
)
def test_what_slither_may_analyse(
    language: str, compiler: str | None, tools: dict[str, str], reason: str | None
) -> None:
    snapshot = SourceSnapshot(language=language, compiler_version=compiler)
    refused = not_runnable(ScriptedRunner(tools=tools), snapshot)
    assert (refused is None) if reason is None else (refused is not None and reason in refused[1])


@pytest.mark.parametrize(
    ("pragmas", "release"),
    [
        ([], "0.8.30"),
        (["^0.8.0"], "0.8.30"),  # the usual one, although there are newer releases
        ([">=0.4.22 <0.9.0", "0.8.x", "*"], "0.8.30"),
        (["0.8.20"], "0.8.20"),
        (["=0.8.20", "^0.8.0"], "0.8.20"),
        ([">=0.8.0 <0.8.20"], "0.8.19"),
        ([">=0.8.0<0.8.20"], "0.8.19"),
        (["0.8.1 - 0.8.5"], "0.8.5"),
        (["<=0.8.4"], "0.8.4"),
        (["0.7.6 || 0.8.7"], "0.8.7"),
        (["not a version"], "0.8.30"),  # the compiler has the last word on it
        (["0.8.1", "0.8.2"], None),
        (["^0.7.0"], None),
        (["~0.7.6"], None),
        (["^0.9"], None),
    ],
)
def test_the_pragma_lines_choose_the_compiler(pragmas: list[str], release: str | None) -> None:
    releases = approved_compilers()
    assert releases[0] == "0.8.30" and len(set(releases)) == len(releases) == 40
    assert choose(pragmas, releases, releases[0]) == release
    files = {f"{n}.sol": {"pragma": pragma} for n, pragma in enumerate(pragmas)}
    snapshot = SourceSnapshot(language="solidity", compiler_version=None, dependency_graph={"files": files})
    if release is None:
        with pytest.raises(SentinelError, match="no compiler fits all pragma lines"):
            command_for(snapshot)
    else:
        assert command_for(snapshot) == slither_command(None if release == "0.8.30" else release)


def test_pragmas_and_records_are_read_as_versions() -> None:
    newest = max(approved_compilers(), key=number)
    assert choose([">0.8.30"], approved_compilers(), "0.8.30") == newest
    assert recorded("v0.8.20+commit.a1b79de6") == recorded("0.8.20") == "0.8.20"
    assert recorded("0.8.20-nightly.2023.5.1+commit.a1b79de6") is None and recorded("vyper:0.3.7") is None


def test_another_compiler_changes_only_the_compiler_of_the_command() -> None:
    command = slither_command("0.8.20")
    changed = [(a, b) for a, b in zip(SLITHER_COMMAND, command, strict=True) if a != b]
    assert changed == [("slither", "slither-0.8.20"), ("/tools/solc/solc.exe", "/tools/solc-0.8.20/solc.exe")]


def test_slither_is_unavailable_and_says_why() -> None:
    with pytest.raises(SentinelError) as exc:
        detect_slither(DISABLED)
    assert exc.value.error_class is ErrorClass.SANDBOX_UNAVAILABLE
    health = engine_health("slither", DISABLED)
    assert health["available"] is False and health["version"] is None and "windows tier" in health["reason"]
    with pytest.raises(SentinelError):
        engine_health("made-up", DISABLED)


@windows_only
def test_builtin_engine_reports_its_version_from_a_real_process() -> None:
    health = engine_health("sentinel-lexical", DISABLED)
    assert health["available"] is True and health["version"] == ENGINE_VERSION and health["duration_ms"] > 0


def test_fingerprint_survives_moved_lines_but_not_changed_code() -> None:
    text = (FIXTURES / "Risky.sol").read_text("utf-8")

    def prints(source: str) -> list[bytes]:
        files = {"Risky.sol": source}
        document = {"engine": "sentinel-lexical", "engine_version": ENGINE_VERSION, "files": [
            {"path": "Risky.sol", "observations": [vars(o) for o in scan(source).observations]}]}  # fmt: skip
        parsed = parse_lexical(json.dumps(document).encode(), set(files))
        return [fingerprint("t", w, excerpt(files, w.locations), 1) for w in parsed.warnings]

    assert prints(text) == prints("// moved\n\n" + text)
    assert prints(text) != prints(text.replace("tx.origin == owner", "tx.origin == msg.sender"))
