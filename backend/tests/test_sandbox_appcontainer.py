"""The Windows sandbox (ADR-045): attempts to get out, to use more than allowed, and to run without protection.

These tests run project-owned Python inside the real container. No tool under test and no contract code is involved.
"""

from __future__ import annotations

import ctypes
import dataclasses
import hashlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import textwrap
import time
import uuid
import zipfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from sentinel.core.config import REPO_ROOT, Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.sandbox import SandboxSpec, appcontainer, build_sandbox_runner, win32
from sentinel.sandbox.appcontainer import AppContainerRunner, Outcome
from sentinel.sandbox.argv import ArgvProfile
from sentinel.sandbox.install import install, tool_folder
from sentinel.sandbox.toolchain import COMMANDS, Command, LockedTool, Toolchain, ToolchainLock, folder_digest

pytestmark = pytest.mark.skipif(os.name != "nt", reason="AppContainer exists on Windows only")

# Kept between test runs; a fresh computer fetches one file of 11 MB from python.org and checks its checksum.
DOWNLOADS = Path(os.environ.get("SENTINEL_TOOLCHAIN_DOWNLOADS", REPO_ROOT / "data" / "toolchain-downloads"))
NO_DIGEST = "sha256:" + "0" * 64
ECHO = ArgvProfile("analyze", "echo", (r".*",), repeat_last=True)


@pytest.fixture(scope="session")
def home(tmp_path_factory: pytest.TempPathFactory) -> Path:
    folder = tmp_path_factory.mktemp("sandbox") / "sandbox"
    toolchain = Toolchain(folder)
    try:
        install(toolchain, "python", toolchain.lock.tools["python"], DOWNLOADS)
    except SentinelError as exc:
        pytest.skip(f"the pinned Python is not available here: {exc.safe_message}")
    return folder


@pytest.fixture
def runner(home: Path) -> Iterator[AppContainerRunner]:
    appcontainer._checked.clear()
    yield AppContainerRunner(home)
    appcontainer._checked.clear()
    assert not list((home / "runs").glob("run-*")), "a run left its folder behind"


def spec(**changes: Any) -> SandboxSpec:
    values: dict[str, Any] = {
        "profile_id": "analyze", "image_digest": NO_DIGEST, "argv": ("echo",), "work_tmpfs_mb": 64, "cpus": 2,
        "memory_mb": 512, "pids": 8, "timeout_s": 30,
    }  # fmt: skip
    return SandboxSpec.model_validate(values | changes)


Inside = Callable[..., Outcome]


@pytest.fixture
def inside(runner: AppContainerRunner, home: Path) -> Inside:
    """Run a Python script in the container and give back what the runner saw."""

    def run(code: str, *, box_check: Callable[[Any], None] | None = None, **changes: Any) -> Outcome:
        abort = changes.pop("should_abort", lambda: False)
        with runner._box(None) as box:
            (box.input / "test.py").write_text(textwrap.dedent(code), encoding="utf-8")
            python = str(home / "tools" / "python" / "python.exe")
            outcome = runner._execute(
                box, [python, "-I", "-S", "-B", "-X", "utf8", str(box.input / "test.py")], env={}, registry=True,
                spec=spec(**changes), should_abort=abort,
            )  # fmt: skip
            if box_check is not None:
                box_check(box)
            return outcome

    return run


# --- getting out --------------------------------------------------------------------------------------------------


def test_nothing_gets_out_and_the_probe_would_notice(runner: AppContainerRunner, tmp_path: Path) -> None:
    answers = runner.self_check()
    assert set(answers["read"].values()) == {"denied", "open"}
    assert [name for name, answer in answers["read"].items() if answer == "open"] == ["input"]
    assert [name for name, answer in answers["write"].items() if answer == "open"] == ["work"]
    assert set(answers["network"].values()) == {"denied"}

    # The same probe as an ordinary process of the same user: everything it reports as denied above works here.
    canary = tmp_path / "canary.txt"
    canary.write_bytes(b"x")
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        for server in (tcp, udp):
            server.bind(("127.0.0.1", 0))
        tcp.listen(1)
        targets = {
            "read": {"canary": str(canary), "home": str(Path.home())}, "write": {"outside": str(tmp_path)},
            "tcp": {"this computer": tcp.getsockname()}, "udp": udp.getsockname(), "name": "localhost",
            "handle": (0, "-"), "process": os.getpid(),
        }  # fmt: skip
        (tmp_path / "targets.json").write_text(json.dumps(targets), encoding="utf-8")
        done = subprocess.run(
            [getattr(sys, "_base_executable", sys.executable), "-I", "-S", str(appcontainer._PROBE),
             str(tmp_path / "targets.json")], capture_output=True, timeout=60, check=True,
        )  # fmt: skip
    free = json.loads(done.stdout)
    assert free["token"]["container"] is False and free["child"]["container"] is False
    assert {*free["read"].values(), *free["write"].values(), *free["network"].values()} == {"open"}
    assert (free["process"], free["scheduler"]) == ("open", "open")
    machine = "open" if ctypes.windll.shell32.IsUserAnAdmin() else "denied"  # settings of the computer
    assert free["registry"] == {"user environment": "open", "user programs": "open", "write": machine}
    assert len(free["environment"]) > len(answers["environment"])


def test_installed_tools_still_work_after_the_next_sign_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every sign-in to Windows has a new identity. Tools are installed in one session and used in later ones."""
    toolchain = Toolchain(tmp_path / "sandbox")
    with monkeypatch.context() as earlier:
        earlier.setattr(win32, "logon_sid", lambda: "S-1-5-5-0-1")
        install(toolchain, "python", toolchain.lock.tools["python"], DOWNLOADS)
    later = AppContainerRunner(tmp_path / "sandbox")
    assert later.self_check()["write"]["tools"] == "denied"


def test_real_project_folders_stay_closed(home: Path) -> None:
    secrets = home.parent / "secrets"
    secrets.mkdir(exist_ok=True)
    settings = Settings(
        _env_file=None, database_url="postgresql://u:p@127.0.0.1/d", sandbox_runtime="appcontainer", sandbox_dir=home,
        artifact_root=home.parent / "artifacts", secrets_dir=secrets,
    )  # fmt: skip
    (home.parent / "artifacts").mkdir(exist_ok=True)
    runner = build_sandbox_runner(settings)
    assert isinstance(runner, AppContainerRunner)
    answers = runner.self_check()["read"]
    assert {"repository", ".git", "artifacts", "provider secrets", "beside the sandbox: secrets"} <= set(answers)
    assert (".env" in answers) == (REPO_ROOT / ".env").exists()
    assert {name for name, answer in answers.items() if answer != "denied"} == {"input"}


def test_the_token_is_a_container_without_capabilities_of_windows(inside: Inside, monkeypatch: Any) -> None:
    seen: list[win32.TokenFacts] = []
    real = win32.token_facts

    def look(process: int) -> win32.TokenFacts:
        seen.append(real(process))
        return seen[-1]

    monkeypatch.setattr(win32, "token_facts", look)
    for _ in range(2):
        assert inside("print('ok')").exit_code == 0
    first, second = seen
    assert first.app_container and first.less_privileged and first.integrity == 0x1000
    assert first.without_user and first.without_admins
    assert first.container_sid != second.container_sid  # one run cannot open the folder of another
    named = {win32.capability_sid("sentinelToolchain"), win32.capability_sid("registryRead")}
    assert set(first.capabilities) == named
    # S-1-15-3-1, -2 and -3 are the three network capabilities
    assert not named & {"S-1-15-3-1", "S-1-15-3-2", "S-1-15-3-3"}


def test_credentials_of_the_worker_do_not_arrive(inside: Inside, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_DATABASE_URL", "postgresql://canary-5511")
    monkeypatch.setenv("SENTINEL_SECRET__RPC", "canary-5512")
    done = inside("import os; print(sorted(os.environ.items()))")
    assert done.exit_code == 0 and b"canary" not in done.stdout and b"SENTINEL" not in done.stdout


def test_one_run_cannot_read_another(runner: AppContainerRunner, inside: Inside) -> None:
    with runner._box(None) as other:
        (other.work / "result.txt").write_text("x", encoding="utf-8")
        done = inside(f"open({str(other.work / 'result.txt')!r})")
    assert done.exit_code == 1 and b"PermissionError" in done.stderr


def test_registry_of_the_user_and_places_of_other_programs_stay_closed(inside: Inside) -> None:
    done = inside(
        """
        import json, os, winreg
        out = {}
        for name, root, key in (
            ("user environment", winreg.HKEY_CURRENT_USER, "Environment"),
            ("user programs", winreg.HKEY_CURRENT_USER, "Software"),
            ("accounts", winreg.HKEY_LOCAL_MACHINE, "SAM\\\\SAM"),
            ("passwords", winreg.HKEY_LOCAL_MACHINE, "SECURITY"),
        ):
            try:
                with winreg.OpenKey(root, key) as handle:
                    out[name] = winreg.QueryInfoKey(handle)[0]
            except OSError as exc:
                out[name] = exc.winerror
        try:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, "Software\\\\SentinelProbe"):
                out["write"] = "open"
        except OSError as exc:
            out["write"] = exc.winerror
        for folder in ("C:\\\\Users", "C:\\\\Users\\\\Public", "D:\\\\"):
            if os.path.exists(folder):
                try:
                    out[folder] = len(os.listdir(folder))
                except OSError as exc:
                    out[folder] = exc.winerror
        print(json.dumps(out))
        """
    )
    answers = json.loads(done.stdout)
    assert set(answers.values()) <= {2, 5}, answers  # not found or access denied


def test_links_made_inside_are_not_followed_outside(inside: Inside, runner: AppContainerRunner, tmp_path: Path) -> None:
    kept = tmp_path / "kept"
    kept.mkdir()
    (kept / "file.txt").write_text("important", encoding="utf-8")
    collected: list[bytes | None] = []

    def look(box: Any) -> None:
        made = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(box.work / "way-out"), str(kept)], capture_output=True, check=False
        )
        assert made.returncode == 0
        collected.append(runner._output(box, "way-out/file.txt"))
        collected.append(runner._output(box, "good.txt"))

    code = """
        import _winapi, os
        open("good.txt", "w").write("ok")
        try:
            _winapi.CreateJunction(%r, os.path.join(os.getcwd(), "link"))
            print(os.listdir("link"))
        except OSError as exc:
            print("denied", exc.winerror)
        """
    done = inside(code % str(kept), box_check=look)
    assert done.stdout.startswith(b"denied"), done.stdout
    assert collected == [None, b"ok"]
    assert (kept / "file.txt").read_text(encoding="utf-8") == "important"  # cleaning up did not follow the link


# --- using too much -----------------------------------------------------------------------------------------------


def test_process_count_is_limited(inside: Inside) -> None:
    done = inside(
        """
        import subprocess, sys
        started = []
        try:
            for _ in range(30):
                started.append(subprocess.Popen([sys.executable, "-I", "-S", "-c", "import time; time.sleep(20)"]))
        except OSError as exc:
            print(len(started), exc.winerror)
        """
    )
    count, code = done.stdout.split()
    assert int(count) <= 7 and code == b"1816"  # with this process at most 8; "not enough quota"


def test_memory_is_limited_for_all_processes_together(inside: Inside) -> None:
    single = inside("x = bytearray(700 * 1024 * 1024); print('got it')")
    assert single.exit_code != 0 and b"got it" not in single.stdout
    together = inside(
        """
        import subprocess, sys
        code = "import time; x = bytearray(200 * 1024 * 1024); time.sleep(2)"
        children = [subprocess.Popen([sys.executable, "-I", "-S", "-c", code]) for _ in range(4)]
        print([child.wait() for child in children].count(0))
        """
    )
    assert int(together.stdout) == 2  # 4 x 200 MB do not fit into 512 MB
    assert together.peak_memory > 400 * 1024 * 1024


def test_time_is_limited(inside: Inside) -> None:
    started = time.monotonic()
    sleeping = inside("import time; time.sleep(60)", timeout_s=1)
    assert sleeping.timed_out and sleeping.exit_code is None and time.monotonic() - started < 10
    # Two busy processes on half a processor: Windows gives them that share and no more.
    busy = inside(
        """
        import subprocess, sys
        code = "while True: pass"
        [subprocess.Popen([sys.executable, "-I", "-S", "-c", code]) for _ in range(2)]
        while True: pass
        """,
        timeout_s=3, cpus=0.5,
    )  # fmt: skip
    assert busy.timed_out and busy.cpu_seconds < 3


def test_output_and_files_are_limited(inside: Inside, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(appcontainer, "OUTPUT_BYTES", 1024 * 1024)
    flood = inside("while True: print('x' * 10000)")
    assert flood.truncated and len(flood.stdout) == 1024 * 1024
    with pytest.raises(SentinelError, match="wrote more than its work folder may hold"):
        inside(
            """
            for number in range(100000):
                open(f"{number}.bin", "wb").write(b"x" * 8 * 1024 * 1024)
            """,
            work_tmpfs_mb=32,
        )


def test_nothing_keeps_running(inside: Inside, runner: AppContainerRunner, home: Path, tmp_path: Path) -> None:
    code = """
        import subprocess, sys
        print(subprocess.Popen([sys.executable, "-I", "-S", "-c", "import time; time.sleep(60)"]).pid)
        """
    left = inside(code)
    assert left.exit_code == 0 and not _runs(int(left.stdout))
    stopped = inside("import time; time.sleep(60)", should_abort=lambda: True)
    assert stopped.cancelled and stopped.exit_code is None

    # A worker that dies takes its sandbox with it, because Windows closes the job.
    script = tmp_path / "worker.py"
    script.write_text(
        textwrap.dedent(
            f"""
            import os
            from pathlib import Path
            from sentinel.sandbox.appcontainer import AppContainerRunner
            print(os.getpid(), flush=True)
            from tests.test_sandbox_appcontainer import spec
            real = AppContainerRunner._create
            def tell(*args, **kwargs):
                child = real(*args, **kwargs)
                import ctypes
                print(ctypes.WinDLL("kernel32").GetProcessId(ctypes.c_void_p(child.handle)), flush=True)
                return child
            AppContainerRunner._create = tell
            runner = AppContainerRunner(Path({str(home)!r}))
            with runner._box(None) as box:
                python = str(runner.toolchain.tools / "python" / "python.exe")
                runner._execute(box, [python, "-I", "-S", "-c", "import time; time.sleep(60)"], env={{}},
                                registry=True, spec=spec())
            """
        ),
        encoding="utf-8",
    )
    worker = subprocess.Popen(
        [sys.executable, str(script)], stdout=subprocess.PIPE, text=True, env={**os.environ, "PYTHONPATH": os.getcwd()}
    )
    assert worker.stdout is not None
    interpreter, process_id = int(worker.stdout.readline()), int(worker.stdout.readline())
    assert _runs(process_id)
    subprocess.run(["taskkill", "/F", "/PID", str(interpreter)], capture_output=True, check=False)
    worker.wait(timeout=10)
    deadline = time.monotonic() + 5
    while _runs(process_id) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not _runs(process_id)
    (left_folder,) = (home / "runs").glob("run-*")  # its folder is removed by a later run once it is old
    os.utime(left_folder, (1, 1))
    runner._sweep()
    assert not left_folder.exists()


def _runs(process_id: int) -> bool:
    listed = subprocess.run(
        ["tasklist", "/FI", f"PID eq {process_id}", "/NH", "/FO", "CSV"],
        capture_output=True,
        check=True,
    )
    return f'"{process_id}"'.encode() in listed.stdout


# --- failing closed -----------------------------------------------------------------------------------------------


@pytest.fixture
def echo(home: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[AppContainerRunner]:
    """A runner with one more pinned tool: a harmless script that says what it was given."""
    folder = tool_folder(home, "echo")
    (folder / "echo.py").write_text(
        "import os, sys, pathlib\n"
        "print(sys.argv[1:], os.environ.get('EXTRA'))\n"
        "pathlib.Path('ran.txt').write_text('ran')\n"
        "pathlib.Path('sub').mkdir()\n"
        "pathlib.Path('sub/out.json').write_text('{}')\n",
        encoding="utf-8",
    )
    command = Command("python/python.exe", ("-I", "-S", "-B", "{tools}/echo/echo.py"), ("echo", "python"), True)
    monkeypatch.setitem(COMMANDS, "echo", command)
    lock = ToolchainLock(
        schema_version=1,
        tools={
            "echo": LockedTool(version="1", license="MIT", downloads=(), digest=folder_digest(folder)),
            "python": Toolchain(home).lock.tools["python"],
        },
    )
    appcontainer._checked.clear()
    runner = AppContainerRunner(home)
    runner.toolchain = Toolchain(home, lock)
    yield runner
    appcontainer._checked.clear()
    shutil.rmtree(folder)


def test_a_pinned_tool_runs_with_short_names_for_its_folders(echo: AppContainerRunner, tmp_path: Path) -> None:
    source = tmp_path / "in"
    (source / "a").mkdir(parents=True)
    (source / "a" / "x.sol").write_text("x", encoding="utf-8")
    result = echo.run(
        spec(argv=("echo", "/input/a/x.sol", "--root", "/input"), image_digest=echo.image_digest("echo"),
             env={"EXTRA": "/work/cache"}, output_files=("sub/out.json", "missing.json", "../../x")),
        ECHO, input_dir=source,
    )  # fmt: skip
    assert result.exit_code == 0 and result.network_isolated and result.environment_removed
    assert result.stdout.split() == [b"['/input\\\\a\\\\x.sol',", b"'--root',", b"'/input']", b"/work\\cache"]
    assert result.outputs == {"sub/out.json": b"{}"}
    assert result.cpu_seconds is not None and result.peak_memory_bytes


@pytest.mark.parametrize("change", ["changed", "added", "removed", "link"])
def test_a_tool_with_other_files_does_not_start(echo: AppContainerRunner, home: Path, change: str) -> None:
    folder = home / "tools" / "echo"
    request = spec(image_digest=echo.image_digest("echo"))
    if change == "changed":
        (folder / "echo.py").write_text("print('other')", encoding="utf-8")
    elif change == "added":
        (folder / "json.py").write_text("print('planted')", encoding="utf-8")
    elif change == "removed":
        (folder / "echo.py").unlink()
    else:
        subprocess.run(["cmd", "/c", "mklink", "/J", str(folder / "l"), str(home)], capture_output=True, check=True)
    with pytest.raises(SentinelError) as failure:
        echo.run(request, ECHO)
    assert failure.value.error_class is ErrorClass.TOOL_UNAVAILABLE
    if change == "link":
        (folder / "l").rmdir()


def test_requests_outside_the_list_are_refused(echo: AppContainerRunner, tmp_path: Path) -> None:
    def refused(kind: ErrorClass, *, name: str = "echo", source: Path | None = None, **changes: Any) -> None:
        values = {"argv": (name,), "image_digest": echo.image_digest("echo")} | changes
        with pytest.raises(SentinelError) as failure:
            echo.run(spec(**values), ArgvProfile("analyze", name, ()), input_dir=source)
        assert failure.value.error_class is kind

    refused(ErrorClass.TOOL_UNAVAILABLE, name="python")
    refused(ErrorClass.TOOL_UNAVAILABLE, name="cmd")
    refused(ErrorClass.TOOL_UNAVAILABLE, image_digest=NO_DIGEST)
    refused(ErrorClass.INVALID_INPUT, env={"PATH": "C:\\"})
    refused(ErrorClass.INVALID_INPUT, env={"a b": "x"})
    linked = tmp_path / "linked"
    linked.mkdir()
    subprocess.run(["cmd", "/c", "mklink", "/J", str(linked / "l"), str(tmp_path)], capture_output=True, check=True)
    refused(ErrorClass.INVALID_INPUT, source=linked)
    (linked / "l").rmdir()


@pytest.mark.parametrize(
    "wrong",
    [{"app_container": False}, {"less_privileged": False}, {"integrity": 0x2000}, {"container_sid": "S-1-15-2-1"},
     {"without_user": False}, {"without_admins": False},
     {"capabilities": ("S-1-15-3-1",)}, "job"],
)  # fmt: skip
def test_an_unexpected_token_never_runs(
    runner: AppContainerRunner, home: Path, monkeypatch: pytest.MonkeyPatch, wrong: Any
) -> None:
    real = win32.token_facts
    if wrong == "job":
        monkeypatch.setattr(win32.Job, "contains", lambda self, process: False)
    else:
        monkeypatch.setattr(win32, "token_facts", lambda process: dataclasses.replace(real(process), **wrong))
    created: list[int] = []
    create = AppContainerRunner._create

    def remember(self: AppContainerRunner, request: dict[str, Any], job: win32.Job) -> win32.Child:
        child = create(self, request, job)
        created.append(ctypes.WinDLL("kernel32").GetProcessId(ctypes.c_void_p(child.handle)))
        return child

    monkeypatch.setattr(AppContainerRunner, "_create", remember)
    with runner._box(None) as box:
        command = [str(home / "tools" / "python" / "python.exe"), "-I", "-S", "-c", "open('ran.txt', 'w')"]
        with pytest.raises(SentinelError) as failure:
            runner._execute(box, command, env={}, registry=True, spec=spec())
        time.sleep(0.2)
        assert failure.value.error_class is ErrorClass.SANDBOX_UNAVAILABLE
        assert not (box.work / "ran.txt").exists()
        assert len(created) == 1 and not _runs(created[0])  # it was stopped and is gone, not left waiting
    assert not runner.runtime_status().available


@pytest.mark.parametrize(
    ("section", "part", "answer"),
    [("read", "canary", "open"), ("registry", "user environment", "open"), ("read", "home", None),
     ("write", "input", "open"), ("write", "work", "denied"),
     ("network", "this computer", "error 10061"), ("network", "names", "open"), ("handle", None, "open"),
     ("breakaway", None, {"container": True, "job": False}), ("child", None, "no answer"),
     ("process", None, None), ("scheduler", None, "open"), ("environment", None, ["PATH", "SENTINEL_X"])],
)  # fmt: skip
def test_one_wrong_or_missing_answer_closes_the_sandbox(
    echo: AppContainerRunner, monkeypatch: pytest.MonkeyPatch, section: str, part: str | None, answer: Any
) -> None:
    real = AppContainerRunner._execute
    started: list[str] = []

    def fake(self: AppContainerRunner, box: Any, argv: Any, **kwargs: Any) -> Outcome:
        started.append(argv[-1])
        outcome = real(self, box, argv, **kwargs)
        answers = json.loads(outcome.stdout)
        holder, key = (answers[section], part) if part else (answers, section)
        holder.pop(key) if answer is None else holder.__setitem__(key, answer)
        return Outcome(**{**vars(outcome), "stdout": json.dumps(answers).encode()})

    monkeypatch.setattr(AppContainerRunner, "_execute", fake)
    status = echo.runtime_status()
    assert not status.available and status.reason.startswith("self-check failed: " + section)
    with pytest.raises(SentinelError) as failure:
        echo.run(spec(image_digest=echo.image_digest("echo")), ECHO)
    assert failure.value.error_class is ErrorClass.SANDBOX_UNAVAILABLE
    assert all(last.endswith("targets.json") for last in started)  # only the probe was started, never the tool


def test_without_python_or_with_a_changed_one_the_sandbox_is_closed(home: Path, tmp_path: Path) -> None:
    empty = AppContainerRunner(tmp_path / f"none-{uuid.uuid4().hex}").runtime_status()
    assert not empty.available and "not installed" in empty.reason
    appcontainer._checked.clear()
    planted = home / "tools" / "python" / "planted.py"
    planted.write_text("x", encoding="utf-8")
    try:
        status = AppContainerRunner(home).runtime_status()
        assert not status.available and "differ" in status.reason
    finally:
        planted.unlink()


# --- installation ---------------------------------------------------------------------------------------------------


def _archive(*members: tuple[str, bytes]) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as bundle:
        for name, content in members:
            bundle.writestr(name, content)
    return data.getvalue()


def _locked(data: bytes, digest: str = "0" * 64, **download: Any) -> LockedTool:
    entry = {"url": "https://example.org/tool.zip", "sha256": hashlib.sha256(data).hexdigest(), "unpack": "all",
             "published_by": "example"}  # fmt: skip
    return LockedTool.model_validate(
        {"version": "1", "license": "MIT", "digest": digest, "downloads": [entry | download]}
    )


def test_a_download_with_another_checksum_is_not_kept(tmp_path: Path) -> None:
    toolchain, tool = Toolchain(tmp_path / "sandbox"), _locked(b"what the publisher released")
    with pytest.raises(SentinelError, match="checksum"):
        install(toolchain, "extra", tool, tmp_path / "cache", lambda _: io.BytesIO(b"something else"))
    assert list((tmp_path / "cache").iterdir()) == [] and not toolchain.tools.exists()


@pytest.mark.parametrize("name", ["../out.txt", "a/../../out.txt", "C:/out.txt", "/out.txt", "a:stream"])
def test_an_archive_cannot_write_outside_its_folder(tmp_path: Path, name: str) -> None:
    data = _archive((name, b"x"))
    toolchain = Toolchain(tmp_path / "sandbox")
    with pytest.raises(SentinelError, match="outside of its folder"):
        install(toolchain, "extra", _locked(data), tmp_path / "cache", lambda _: io.BytesIO(data))
    assert not list(tmp_path.rglob("out.txt")) and list(toolchain.tools.iterdir()) == []


def test_unexpected_contents_are_not_installed(tmp_path: Path) -> None:
    data = _archive(("tool.exe", b"x"))
    toolchain = Toolchain(tmp_path / "sandbox")
    with pytest.raises(SentinelError, match="not the pinned ones"):
        install(toolchain, "extra", _locked(data), tmp_path / "cache", lambda _: io.BytesIO(data))
    with pytest.raises(SentinelError, match="not in the archive"):
        install(toolchain, "extra", _locked(data, unpack=["other.exe"]), tmp_path / "cache", lambda _: io.BytesIO(data))
    assert list(toolchain.tools.iterdir()) == []


def test_the_lock_file_accepts_only_exact_https_downloads() -> None:
    for change in ({"url": "http://example.org/tool.zip"}, {"sha256": "abc"}, {"url": "file:///C:/tool.zip"}):
        with pytest.raises(ValueError, match="validation error"):
            _locked(b"", **change)


def test_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("SENTINEL_SANDBOX_RUNTIME", "SENTINEL_SANDBOX_DIR"):
        monkeypatch.delenv(name, raising=False)

    def build(**values: Any) -> Settings:
        return Settings(_env_file=None, database_url="postgresql://u:p@127.0.0.1/d", **values)

    for wrong in ({}, {"sandbox_dir": "relative"}, {"sandbox_dir": REPO_ROOT / "sandbox"}):
        with pytest.raises(ValueError, match="SENTINEL_SANDBOX_DIR"):
            build(sandbox_runtime="appcontainer", **wrong)
    allowed = build(sandbox_runtime="appcontainer", sandbox_dir=tmp_path, worker_queues=("core", "exec"))
    assert allowed.sandbox_runtime == "appcontainer"
    assert build().sandbox_runtime == "disabled"
