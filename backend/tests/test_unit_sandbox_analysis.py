"""Sandbox refusal, argv validation, engine status and the lexical scanner (no database)."""

from __future__ import annotations

import hashlib
import io
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from sentinel.analysis.engines import EngineStatus, engine_statuses
from sentinel.analysis.lexical import scan
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.platform import IS_WINDOWS
from sentinel.sandbox import DisabledSandboxRunner, SandboxSpec, build_sandbox_runner
from sentinel.sandbox.argv import ArgvProfile, validate_argv
from sentinel.sandbox.install import install
from sentinel.sandbox.toolchain import (
    COMMANDS,
    LockedTool,
    SolcRelease,
    Toolchain,
    ToolchainLock,
    approved_compilers,
    load_lock,
)

PROFILE = ArgvProfile(
    profile_id="analyze",
    executable="slither",
    arg_patterns=(r"/input/[A-Za-z0-9_./-]{1,200}", r"--json", r"/work/out\.json"),
)
DIGEST = "sha256:" + "a" * 64
windows_only = pytest.mark.skipif(not IS_WINDOWS, reason="access lists of Windows")


def spec(**kw: object) -> SandboxSpec:
    values: dict[str, object] = {
        "profile_id": "analyze",
        "image_digest": DIGEST,
        "argv": ("slither", "/input/src", "--json", "/work/out.json"),
        "work_tmpfs_mb": 64,
        "cpus": 1.0,
        "memory_mb": 512,
        "pids": 64,
        "timeout_s": 60,
    }
    values.update(kw)
    return SandboxSpec.model_validate(values)


def test_disabled_runner_refuses_and_never_spawns(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_: object, **__: object) -> None:
        raise AssertionError("a process was started")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    runner = build_sandbox_runner(Settings(_env_file=None, database_url="postgresql://u:p@127.0.0.1/d"))
    status = runner.runtime_status()
    assert status.available is False
    assert status.runtime == "disabled"
    with pytest.raises(SentinelError) as info:
        runner.run(spec(), PROFILE)
    assert info.value.error_class == ErrorClass.SANDBOX_UNAVAILABLE


def test_disabled_runner_validates_argv_before_refusing() -> None:
    runner = DisabledSandboxRunner(runtime="disabled", reason="test")
    with pytest.raises(SentinelError) as info:
        runner.run(spec(argv=("bash", "-c", "id")), PROFILE)
    assert info.value.error_class == ErrorClass.INVALID_INPUT


def test_unimplemented_backends_are_reported_unavailable() -> None:
    runner = DisabledSandboxRunner(runtime="podman", reason="the podman backend is not implemented yet")
    assert runner.runtime_status().available is False


@pytest.mark.parametrize(
    "argv",
    [
        ("sh", "/input/x"),
        ("slither", "/input/x;rm -rf /", "--json", "/work/out.json"),
        ("slither", "/input/../etc/passwd", "--json", "/work/out.json"),
        ("slither", "/input/x", "--json", "/work/out.json", "extra"),
        ("slither", "/input/$(id)", "--json", "/work/out.json"),
        ("slither", "/input/x", "--solc-args", "/work/out.json"),
    ],
)
def test_argv_validator_rejects(argv: tuple[str, ...]) -> None:
    with pytest.raises(SentinelError):
        validate_argv(PROFILE, argv)


def test_argv_validator_accepts_profile() -> None:
    validate_argv(PROFILE, ("slither", "/input/contracts/Token.sol", "--json", "/work/out.json"))


def test_network_is_not_representable() -> None:
    with pytest.raises(ValidationError):
        spec(network="bridge")
    with pytest.raises(ValidationError):
        spec(image_digest="latest")


def test_every_release_of_the_compiler_is_pinned_like_a_tool() -> None:
    lock = load_lock()
    assert lock.tools["solc"].version not in lock.solc_releases
    for release in lock.solc_releases:
        tool, main = lock.tools[f"solc-{release}"], lock.tools["solc"]
        (download,) = tool.downloads
        assert download.url.startswith(
            f"https://binaries.soliditylang.org/windows-amd64/solc-windows-amd64-v{release}+"
        )
        assert (tool.version, tool.license, download.unpack) == (release, main.license, main.downloads[0].unpack)
    assert len({tool.digest for tool in lock.tools.values()}) == len(lock.tools)


def test_a_release_changes_the_compiler_of_a_command_and_nothing_else(tmp_path: Path) -> None:
    tools = Toolchain(tmp_path)
    slither, solc = tools.command("slither-0.8.20"), tools.command("solc-0.8.20")
    assert (slither.program, slither.arguments) == (COMMANDS["slither"].program, COMMANDS["slither"].arguments)
    assert slither.needs == ("slither", "python", "solc-0.8.20") and slither.registry
    assert (solc.program, solc.needs, solc.registry) == ("solc-0.8.20/solc.exe", ("solc-0.8.20",), False)
    names = ["slither", *(f"slither-{release}" for release in approved_compilers()[1:])]
    assert len({tools.digest(name) for name in names}) == 40  # a result always names the compiler behind it
    for name in ("forge-0.8.20", "slither-0.7.6", "solc-0.8.30", "solc-0.8.20/..", "solc-", "python"):
        with pytest.raises(SentinelError, match="not allowed in the sandbox"):
            tools.command(name)
    with pytest.raises(SentinelError, match=r"not installed.*Demo\.cmd -Compiler 0\.8\.20"):
        tools.verify("solc-0.8.20")
    with pytest.raises(SentinelError, match=r"not installed for the sandbox$"):
        tools.verify("solc")


@windows_only
@pytest.mark.parametrize("keep", [True, False])
def test_an_installed_release_is_checked_again(tmp_path: Path, keep: bool) -> None:
    content = b"stands for a compiler"
    release = SolcRelease(commit="0" * 8, sha256=hashlib.sha256(content).hexdigest())
    lock = ToolchainLock(schema_version=1, solc_releases={"0.8.99": release}, tools={})
    tools, cache = Toolchain(tmp_path / "sandbox", lock), tmp_path / "cache"
    tool: LockedTool = lock.tools["solc-0.8.99"]
    assert install(tools, "solc-0.8.99", tool, cache, lambda url: io.BytesIO(content), keep=keep) == tool.digest
    assert tools.verify("solc-0.8.99") == tool.digest and len(list(cache.iterdir())) == keep
    (tools.tools / "solc-0.8.99" / "solc.exe").write_bytes(b"another compiler")
    with pytest.raises(SentinelError, match="differ from the pinned ones"):
        tools.verify("solc-0.8.99")


def test_engine_statuses_are_honest() -> None:
    engines = {e.id: e for e in engine_statuses(DisabledSandboxRunner(runtime="disabled", reason="windows"))}
    assert engines["sentinel-lexical"].status == EngineStatus.AVAILABLE
    external = [e for e in engines.values() if e.execution == "isolated_sandbox"]
    assert {e.id for e in external} >= {"slither", "solc", "forge", "echidna", "mythril"}
    assert all(e.status == EngineStatus.DISABLED_REQUIRES_ISOLATED_EXECUTION for e in external)


SOURCE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./Ownable.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/* tx.origin in a block comment must be ignored; selfdestruct( too */
contract Vault is Ownable {
    string constant NOTE = "tx.origin and delegatecall in a string are ignored";
    function withdraw() external {
        require(tx.origin == owner, "only owner"); // tx.origin in a line comment ignored
        (bool ok, ) = msg.sender.call{value: address(this).balance}("");
        require(ok);
    }
    function proxy(address impl, bytes calldata data) external {
        (bool ok, ) = impl.delegatecall(data);
        assembly { let x := 1 }
        unchecked { uint256 y = block.timestamp + 1; }
    }
}

library Math {}
interface IVault {}
abstract contract Base {}
"""


def test_lexical_scan_reports_constructs_outside_comments_and_strings() -> None:
    report = scan(SOURCE)
    assert report.kind == "lexical_observations_not_findings"
    assert report.spdx_identifiers == ["MIT"]
    assert report.pragmas == ["^0.8.20"]
    assert report.floating_pragma is True
    assert report.imports == ["./Ownable.sol", "@openzeppelin/contracts/token/ERC20/IERC20.sol"]
    assert [(d["kind"], d["name"]) for d in report.declarations] == [
        ("contract", "Vault"),
        ("library", "Math"),
        ("interface", "IVault"),
        ("abstract contract", "Base"),
    ]
    found = {(o.rule, o.line) for o in report.observations}
    assert found == {
        ("floating-pragma", 2),
        ("tx-origin", 11),
        ("low-level-call", 12),
        ("delegatecall", 16),
        ("inline-assembly", 17),
        ("unchecked-block", 18),
        ("block-timestamp", 18),
    }


def test_lexical_scan_exact_pragma_and_size_limit() -> None:
    assert scan("pragma solidity 0.8.24;\ncontract A {}").floating_pragma is False
    with pytest.raises(SentinelError) as info:
        scan("a" * (2 * 1024 * 1024 + 1))
    assert info.value.error_class == ErrorClass.INVALID_INPUT


def test_lexical_scan_is_linear_on_pathological_input() -> None:
    start = datetime.now(UTC)
    scan(("/*" + "a" * 1000) * 1000 + '"' * 10000 + "tx . origin " * 20000)
    assert (datetime.now(UTC) - start).total_seconds() < 10
