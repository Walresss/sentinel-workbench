"""``sentinel.cli demo``: shows the Windows sandbox at work, without database, worker or browser.

It uses the same runner, limits and parsers as the application and only the demonstration contracts of this repository.
Every printed line is the result of a real run; a wrong or missing result ends the demo with an error.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from sentinel.analysis.adapters import SLITHER, SLITHER_COMMAND, parse_slither
from sentinel.analysis.external import LIMITS, write_input
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.sandbox.appcontainer import AppContainerRunner
from sentinel.sandbox.argv import ArgvProfile
from sentinel.sandbox.runner import SandboxSpec
from sentinel.validation.execution import execute, tools_digest
from sentinel.validation.fixtures import load_fixtures

PAIRS = ("reentrancy", "access-control")
_EXPLAINED = {
    "REPRODUCED_LOCALLY": "the attack worked",
    "NOT_REPRODUCED": "the attack failed",
}


def run_demo(sandbox: AppContainerRunner, fixtures_dir: Path) -> None:
    _attempts(sandbox)
    _slither(sandbox, fixtures_dir)
    _tests(sandbox, fixtures_dir)


def _attempts(sandbox: AppContainerRunner) -> None:
    print("1/3  A program inside the sandbox tries to get out")
    answers = sandbox.self_check()  # raises unless every single attempt was refused
    reads = [name for name, answer in answers["read"].items() if answer == "denied"]
    writes = [name for name, answer in answers["write"].items() if answer == "denied"]
    for what, names in (
        ("read", reads), ("write to", writes), ("use the network", list(answers["network"])),
        ("open the registry", list(answers["registry"])),
    ):  # fmt: skip
        print(f"     refused  {what}: {', '.join(names)}")
    print("     refused  touch the calling process, use its open file, start a scheduled task, leave the job")


def _slither(sandbox: AppContainerRunner, fixtures_dir: Path) -> None:
    print(f"2/3  Slither {sandbox.installed(SLITHER)} reads a vault with a known mistake, inside the sandbox")
    files = {"src/Vault.sol": (fixtures_dir / "vault" / "Vulnerable.sol").read_text("utf-8")}
    with tempfile.TemporaryDirectory(prefix="sentinel-demo-") as directory:
        write_input(files, {}, Path(directory))
        spec = SandboxSpec(
            profile_id="analyze", image_digest=sandbox.image_digest(SLITHER), argv=SLITHER_COMMAND, **LIMITS
        )
        result = sandbox.run(spec, ArgvProfile.exact("analyze", SLITHER_COMMAND), input_dir=Path(directory))
    parsed = parse_slither(result.stdout, set(files))
    for warning in sorted(parsed.warnings, key=lambda w: (w.tool_severity != "High", w.detector_id)):
        lines = sorted({place["line_start"] for place in warning.locations})
        where = f"line {lines[0]}" if lines else "no line"
        print(f"     {warning.tool_severity:13} {warning.detector_id} ({where})")
    if "reentrancy-eth" not in {warning.detector_id for warning in parsed.warnings}:
        raise SentinelError(ErrorClass.PERMANENT, "Slither did not report the known mistake")


def _tests(sandbox: AppContainerRunner, fixtures_dir: Path) -> None:
    print(
        f"3/3  Foundry {sandbox.installed('forge')} attacks each contract and its repaired version, inside the sandbox"
    )
    fixtures = load_fixtures(fixtures_dir)
    owned = [loaded.project for loaded in fixtures.values()]
    for name in PAIRS:
        for variant in ("vulnerable", "safe"):
            loaded = fixtures[f"{name}-{variant}"]
            done = execute(loaded.project, sandbox=sandbox, image_digest=tools_digest(sandbox, None), owned=owned)
            shown = _EXPLAINED.get(done.verdict.result, done.verdict.reason)
            print(f"     {name:15} {variant:11} {shown}")
            if done.verdict.result != loaded.spec.expected_result or not done.isolated:
                raise SentinelError(ErrorClass.PERMANENT, f"unexpected result: {done.verdict.reason}")
