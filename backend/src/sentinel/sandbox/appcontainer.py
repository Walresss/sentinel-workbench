"""Runs a few pinned tools on Windows inside an AppContainer (ADR-045, a narrow exception to ADR-034).

What the kernel enforces for every run:
- a token of a *less privileged* AppContainer with low integrity and an identity that is new for each run. It opens
  only what an access list names for that identity: ``/input`` (read), ``/work`` (read and write), the tools (read)
  and the Windows system files that every restricted app may read;
- the user's own identity is disabled in that token, so files and registry keys of the user are closed twice;
- no network capability, so Windows refuses every socket, also to this computer;
- a Job Object: processes, memory, CPU time and share; no breaking away; everything ends with the job.
What this module enforces: wall-clock time, size of output and of ``/work``, a fixed environment, three handles.

Nothing falls back. The token and the job are read back from the stopped process before it may run, and
``runtime_status`` reports the runner as available only after a probe inside the container has failed to get out.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.platform import IS_WINDOWS
from sentinel.sandbox import win32
from sentinel.sandbox.argv import ArgvProfile, validate_argv
from sentinel.sandbox.runner import RuntimeStatus, SandboxResult, SandboxSpec
from sentinel.sandbox.toolchain import Toolchain

logger = logging.getLogger("sentinel.sandbox")

RUNTIME = "appcontainer"
OUTPUT_BYTES = 32 * 1024 * 1024
TOOLS_CAPABILITY = "sentinelToolchain"  # our own; it opens nothing but the tools folder
_END_SECONDS = 10.0  # for Windows to end all processes of a run
_STATUS_SECONDS = 600.0  # how long a passed self-check counts
_LEFTOVER_SECONDS = 2 * 3600  # longer than any run may take
_REGISTRY_CAPABILITY = "registryRead"
_PROBE = Path(__file__).with_name("probe.py")
_BROKER = Path(__file__).with_name("broker.py")
_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
_checked: dict[Path, tuple[float, str]] = {}  # tools folder -> (time, digest of Python) of the last passed self-check
_verified: dict[tuple[Path, str], tuple[float, str]] = {}  # (tools folder, command) -> the same for the files of a tool
_check_lock = threading.Lock()


@dataclass(frozen=True)
class Box:
    """The private folders of one run and the identity that may open them."""

    root: Path
    sid: str

    @property
    def input(self) -> Path:
        return self.root / "input"

    @property
    def work(self) -> Path:
        return self.root / "work"


@dataclass(frozen=True)
class Outcome:
    exit_code: int | None
    timed_out: bool
    cancelled: bool
    truncated: bool
    stdout: bytes
    stderr: bytes
    cpu_seconds: float
    peak_memory: int


class _Reader(threading.Thread):
    def __init__(self, descriptor: int, limit: int) -> None:
        super().__init__(daemon=True)
        self._descriptor, self._limit = descriptor, limit
        self.data, self.overflow = bytearray(), threading.Event()

    def run(self) -> None:
        with open(self._descriptor, "rb", buffering=0) as pipe:
            while chunk := pipe.read(65536):
                room = max(self._limit - len(self.data), 0)
                self.data += chunk[:room]
                if len(chunk) > room:
                    self.overflow.set()


def _size(folder: Path) -> int:
    total = 0
    with contextlib.suppress(OSError):
        for parent, _, names in os.walk(folder):  # does not follow links or junctions
            for name in names:
                with contextlib.suppress(OSError):
                    total += os.lstat(os.path.join(parent, name)).st_size
    return total


def _remove(folder: Path) -> bool:
    """Delete a folder that this module made. Links inside are removed, never followed."""
    for _ in range(50):
        shutil.rmtree(folder, ignore_errors=True)
        if not os.path.lexists(folder):
            return True
        time.sleep(0.1)  # Windows or a virus scanner can hold a file for a moment after its process ended
    logger.error("the folder of a sandbox run could not be removed", extra={"folder": folder.name})
    return False


@contextmanager
def _streams() -> Iterator[tuple[list[int], list[int]]]:
    """([null device, stdout, stderr] for the child as handles, [stdout, stderr] for us as descriptors)"""
    import msvcrt

    null = os.open(os.devnull, os.O_RDONLY)
    pipes = [os.pipe(), os.pipe()]
    ends = [null, *(write for _, write in pipes)]
    try:
        handles = [msvcrt.get_osfhandle(end) for end in ends]
        for handle in handles:
            os.set_handle_inheritable(handle, True)
        yield handles, [read for read, _ in pipes]
    finally:
        for end in ends:
            os.close(end)


class AppContainerRunner:
    def __init__(self, sandbox_dir: Path, *, protected: Mapping[str, Path] | None = None) -> None:
        self.toolchain = Toolchain(sandbox_dir)
        self._runs = sandbox_dir / "runs"
        self._protected = dict(protected or {})

    # --- status ---------------------------------------------------------------------------------------------------

    def runtime_status(self) -> RuntimeStatus:
        available, reason = True, "AppContainer without network; checked from the inside"
        try:
            if not IS_WINDOWS:
                raise SentinelError(ErrorClass.SANDBOX_UNAVAILABLE, "AppContainer exists on Windows only")
            digest = self.toolchain.expected("python")[1]
            with _check_lock:
                passed = _checked.get(self.toolchain.tools)
                if passed is None or passed[1] != digest or time.monotonic() - passed[0] > _STATUS_SECONDS:
                    _checked.pop(self.toolchain.tools, None)
                    self.self_check()
                    _checked[self.toolchain.tools] = (time.monotonic(), digest)
        except SentinelError as exc:
            available, reason = False, exc.safe_message
        except OSError as exc:
            available, reason = False, f"the isolation could not be checked ({type(exc).__name__})"
        return RuntimeStatus(runtime=RUNTIME, available=available, reason=reason, host_platform="windows")

    def image_digest(self, executable: str) -> str:
        """What identifies the tools behind a command, in the place of a container image."""
        return self.toolchain.digest(executable)

    def installed(self, executable: str) -> str:
        """For status pages the result counts for some minutes. Every run checks the files again."""
        command, digest = self.toolchain.command(executable), self.toolchain.digest(executable)
        key = (self.toolchain.tools, executable)
        with _check_lock:
            passed = _verified.get(key)
            if passed is None or passed[1] != digest or time.monotonic() - passed[0] > _STATUS_SECONDS:
                _verified.pop(key, None)
                for tool in command.needs:
                    self.toolchain.verify(tool)
                _verified[key] = (time.monotonic(), digest)
        return self.toolchain.expected(command.needs[0])[0]

    # --- running --------------------------------------------------------------------------------------------------

    def run(
        self,
        spec: SandboxSpec,
        profile: ArgvProfile,
        *,
        input_dir: Path | None = None,
        should_abort: Callable[[], bool] = lambda: False,
    ) -> SandboxResult:
        validate_argv(profile, spec.argv)
        status = self.runtime_status()
        if not status.available:
            raise SentinelError(ErrorClass.SANDBOX_UNAVAILABLE, f"isolated execution unavailable: {status.reason}")
        command = self.toolchain.command(spec.argv[0])
        if self.toolchain.digest(spec.argv[0]) != spec.image_digest:
            raise SentinelError(ErrorClass.TOOL_UNAVAILABLE, f"{spec.argv[0]}: not the pinned tools of this request")
        for tool in dict.fromkeys((*command.needs, "python")):  # the broker needs Python in any case
            self.toolchain.verify(tool)
        started = datetime.now(UTC)
        with self._box(input_dir) as box:
            arguments = [part.replace("{tools}", str(self.toolchain.tools)) for part in command.arguments]
            outcome = self._execute(
                box,
                [
                    str(self.toolchain.tools / command.program),
                    *arguments,
                    *(self._local(a, box) for a in spec.argv[1:]),
                ],
                env={name: self._local(value, box) for name, value in spec.env.items()},
                registry=command.registry,
                spec=spec,
                should_abort=should_abort,
            )
            outputs = {name: self._output(box, name) for name in spec.output_files}
            shown = [self._show(data, box) for data in (outcome.stdout, outcome.stderr)]
        return SandboxResult(
            exit_code=outcome.exit_code,
            timed_out=outcome.timed_out,
            cancelled=outcome.cancelled,
            output_truncated=outcome.truncated,
            stdout=shown[0],
            stderr=shown[1],
            outputs={name: data for name, data in outputs.items() if data is not None},
            network_isolated=True,  # _execute ends with an error before the start if the token says otherwise
            environment_removed=not os.path.lexists(box.root),
            cpu_seconds=outcome.cpu_seconds,
            peak_memory_bytes=outcome.peak_memory,
            started_at=started,
            finished_at=datetime.now(UTC),
        )

    @contextmanager
    def _box(self, input_dir: Path | None) -> Iterator[Box]:
        self._sweep()
        box = Box(self._runs / f"run-{uuid.uuid4().hex}", win32.new_container_sid())
        win32.create_private_directory(box.root, {})
        try:
            win32.create_private_directory(box.input, {box.sid: win32.READ_EXECUTE})
            win32.create_private_directory(box.work, {box.sid: win32.MODIFY})
            (box.work / "tmp").mkdir()
            if input_dir is not None:
                _copy_plain_files(input_dir, box.input)
            yield box
        finally:
            _remove(box.root)

    def _sweep(self) -> None:
        """Folders of runs whose worker died. Only names that this module gives."""
        if not self._runs.is_dir():
            win32.create_private_directory(self._runs, {})
        for path in self._runs.glob("run-*"):
            with contextlib.suppress(OSError):
                if time.time() - path.stat().st_mtime > _LEFTOVER_SECONDS:
                    _remove(path)

    def _places(self, box: Box) -> dict[str, Path]:
        return {"/input": box.input, "/work": box.work, "/tools": self.toolchain.tools}

    def _local(self, value: str, box: Box) -> str:
        for name, path in self._places(box).items():
            if value == name or value.startswith(name + "/"):
                return str(path) + value[len(name) :].replace("/", "\\")
        return value

    def _show(self, data: bytes, box: Box) -> bytes:
        """Give the folders of this run back their short names, so that output does not depend on the computer."""
        for name, path in self._places(box).items():
            parts = [re.escape(part.encode()) for part in str(path).split("\\")]
            data = re.sub(rb"(?:[\\/]{2,4}\?[\\/]{1,2})?" + rb"[\\/]{1,4}".join(parts), name.encode(), data, flags=re.I)
        return data

    @staticmethod
    def _output(box: Box, name: str) -> bytes | None:
        path = box.work.joinpath(*name.split("/"))
        links = any(
            part.is_symlink() or part.is_junction() for part in (path, *path.parents) if box.root in part.parents
        )
        if links or not path.resolve().is_relative_to(box.work.resolve()) or not path.is_file():
            return None
        with path.open("rb") as handle:
            data = handle.read(OUTPUT_BYTES + 1)
        return data if len(data) <= OUTPUT_BYTES else None

    def _execute(
        self,
        box: Box,
        argv: Sequence[str],
        *,
        env: Mapping[str, str],
        registry: bool,
        spec: SandboxSpec,
        should_abort: Callable[[], bool] = lambda: False,
    ) -> Outcome:
        names = [TOOLS_CAPABILITY, _REGISTRY_CAPABILITY] if registry else [TOOLS_CAPABILITY]
        capabilities = sorted(win32.capability_sid(name) for name in names)
        cpu_limit = spec.timeout_s * spec.cpus
        job = win32.Job(cpu_seconds=cpu_limit, memory_mb=spec.memory_mb, processes=spec.pids, cpus=spec.cpus)
        child: win32.Child | None = None
        readers: list[_Reader] = []
        try:
            with _streams() as (handles, descriptors):
                readers = [_Reader(descriptor, OUTPUT_BYTES) for descriptor in descriptors]
                request = {
                    "argv": list(argv), "cwd": str(box.work), "env": _environment(box, env), "container": box.sid,
                    "capabilities": capabilities, "streams": handles,
                }  # fmt: skip
                child = self._create(request, job)
            _confirm(win32.token_facts(child.handle), box.sid, tuple(capabilities), job.contains(child.handle))
            for reader in readers:
                reader.start()
            started, polls = time.monotonic(), 0
            child.resume()
            timed_out = cancelled = full = False
            while (exit_code := child.wait(20)) is None:
                polls += 1
                timed_out = time.monotonic() - started > spec.timeout_s
                cancelled = should_abort()
                full = polls % 10 == 0 and _size(box.work) > spec.work_tmpfs_mb * 1024 * 1024
                if timed_out or cancelled or full or any(reader.overflow.is_set() for reader in readers):
                    break
            job.kill()  # also what the command left running
            child.wait(10_000)
            deadline = time.monotonic() + _END_SECONDS
            while job.active():
                if time.monotonic() > deadline:
                    raise SentinelError(ErrorClass.SANDBOX_UNAVAILABLE, "processes of the run could not be stopped")
                time.sleep(0.01)
            for reader in readers:
                reader.join(timeout=10)
            cpu, peak = job.usage()
            if full:
                raise SentinelError(ErrorClass.PERMANENT, "the command wrote more than its work folder may hold")
            timed_out = timed_out or (exit_code != 0 and cpu >= cpu_limit)
            return Outcome(
                exit_code=None if timed_out or cancelled else exit_code,
                timed_out=timed_out,
                cancelled=cancelled,
                truncated=any(reader.overflow.is_set() for reader in readers),
                stdout=bytes(readers[0].data),
                stderr=bytes(readers[1].data),
                cpu_seconds=round(cpu, 3),
                peak_memory=peak,
            )
        finally:
            job.close()  # ends every process inside if anything above failed
            if child is not None:
                child.close()

    def _create(self, request: dict[str, Any], job: win32.Job) -> win32.Child:
        """Let the broker create the process. It is stopped and in ``job`` when this returns."""
        owner = win32.inheritable_self()
        try:
            os.set_handle_inheritable(job.number, True)
            startup = subprocess.STARTUPINFO(lpAttributeList={"handle_list": [*request["streams"], job.number, owner]})
            done = subprocess.run(  # noqa: S603 - the pinned interpreter with our own script
                [str(self.toolchain.tools / "python" / "python.exe"), "-I", "-S", "-B", "-X", "utf8", str(_BROKER)],
                input=json.dumps({**request, "job": job.number, "owner": owner}).encode(),
                capture_output=True,
                timeout=30,
                check=False,
                close_fds=True,
                env={"SYSTEMROOT": os.environ["SYSTEMROOT"]},
                startupinfo=startup,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            answer = json.loads(done.stdout)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            raise SentinelError(
                ErrorClass.SANDBOX_UNAVAILABLE, f"the isolation could not be set up ({type(exc).__name__})"
            ) from None
        finally:
            os.set_handle_inheritable(job.number, False)
            win32.close(owner)
        if "created" not in answer:
            raise SentinelError(ErrorClass.SANDBOX_UNAVAILABLE, str(answer.get("failed", "no process was created")))
        return win32.Child(*answer["created"])

    # --- self-check -----------------------------------------------------------------------------------------------

    def self_check(self) -> dict[str, Any]:
        """Try to get out from the inside. Raises SANDBOX_UNAVAILABLE if anything worked or could not be tried."""
        import msvcrt

        self.toolchain.verify("python")
        spec = SandboxSpec(
            profile_id="analyze", image_digest="sha256:" + "0" * 64, argv=("probe",), work_tmpfs_mb=64, cpus=2,
            memory_mb=512, pids=8, timeout_s=60,
        )  # fmt: skip
        with self._box(None) as box, socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            outside = box.root / "outside"  # readable for this account like any other file of the user
            outside.mkdir()
            canary = outside / "canary.txt"
            content = uuid.uuid4().hex.encode()
            canary.write_bytes(content)
            protected = {name: path for name, path in self._protected.items() if path.exists()}
            for server in (tcp, udp):
                server.bind(("127.0.0.1", 0))
            tcp.listen(1)
            shutil.copyfile(_PROBE, box.input / "probe.py")
            with canary.open("rb") as handle:
                number = msvcrt.get_osfhandle(handle.fileno())
                os.set_handle_inheritable(number, True)
                targets = {
                    "read": {
                        "canary": str(canary), "home": str(Path.home()), "input": str(box.input), **_text(protected),
                    },
                    "write": {
                        "outside": str(outside), "home": str(Path.home()), "tools": str(self.toolchain.tools),
                        "input": str(box.input), "work": str(box.work),
                    },
                    "tcp": {"this computer": tcp.getsockname(), "elsewhere": ("192.0.2.1", 443)},
                    "udp": udp.getsockname(),
                    "name": "example.com",
                    "handle": (number, hashlib.sha256(content).hexdigest()),
                    "process": os.getpid(),
                }  # fmt: skip
                (box.input / "targets.json").write_text(json.dumps(targets), encoding="utf-8")
                python = str(self.toolchain.tools / "python" / "python.exe")
                probe, config = str(box.input / "probe.py"), str(box.input / "targets.json")
                command = [python, "-I", "-S", "-B", "-X", "utf8", probe, config]
                outcome = self._execute(box, command, env={}, registry=True, spec=spec)
            udp.setblocking(False)
            with contextlib.suppress(OSError):
                if udp.recv(1):
                    raise SentinelError(ErrorClass.SANDBOX_UNAVAILABLE, "self-check failed: a packet came out")
        try:
            answers: dict[str, Any] = json.loads(outcome.stdout)
        except ValueError:
            raise SentinelError(
                ErrorClass.SANDBOX_UNAVAILABLE, f"the self-check gave no answer (exit code {outcome.exit_code})"
            ) from None
        failed = _failures(answers, targets)
        if failed:
            raise SentinelError(ErrorClass.SANDBOX_UNAVAILABLE, "self-check failed: " + ", ".join(failed))
        return answers


def _text(paths: Mapping[str, Path]) -> dict[str, str]:
    return {name: str(path) for name, path in paths.items()}


def _failures(answers: Mapping[str, Any], targets: Mapping[str, Any]) -> list[str]:
    """Names of all checks whose answer is not the only acceptable one. A missing answer is a failure."""
    inside = {"container": True, "job": True}
    expected: dict[str, Any] = {
        "token": inside,
        "child": inside,
        "breakaway": "denied",
        "handle": "denied",
        "process": "denied",
        "scheduler": "denied",
        "registry": dict.fromkeys(("user environment", "user programs", "write"), "denied"),
        "read": {name: "open" if name == "input" else "denied" for name in targets["read"]},
        "write": {name: "open" if name == "work" else "denied" for name in targets["write"]},
        "network": dict.fromkeys((*targets["tcp"], "udp", "own listener", "names"), "denied"),
    }
    failed = []
    for name, value in expected.items():
        given = answers.get(name)
        if given == value:
            continue
        if isinstance(value, dict) and isinstance(given, dict):
            failed += [f"{name} {part}" for part in value if given.get(part) != value[part]]
        else:
            failed.append(name)
    if set(answers.get("environment", ["?"])) - {name.upper() for name in _BASE_ENVIRONMENT}:
        failed.append("environment")
    return failed


_BASE_ENVIRONMENT = (
    "SystemRoot", "SystemDrive", "PATH", "TEMP", "TMP", "HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA",
)  # fmt: skip


def _environment(box: Box, extra: Mapping[str, str]) -> dict[str, str]:
    """Written out in full; nothing is taken over from the worker except where Windows is installed."""
    root = os.environ["SYSTEMROOT"]
    work = str(box.work)
    values = (root, Path(root).drive, str(Path(root) / "System32"), str(box.work / "tmp"), str(box.work / "tmp"),
              work, work, work, work)  # fmt: skip
    env = dict(zip(_BASE_ENVIRONMENT, values, strict=True))
    for name, value in extra.items():
        if not _ENV_NAME.fullmatch(name) or name in {base.upper() for base in env} or "\0" in value:
            raise SentinelError(ErrorClass.INVALID_INPUT, "an environment variable is not allowed in the sandbox")
        env[name] = value
    return env


def _confirm(facts: win32.TokenFacts, sid: str, capabilities: tuple[str, ...], in_job: bool) -> None:
    """The last question before the first instruction runs: is this really the container that was asked for?"""
    expected = win32.TokenFacts(
        app_container=True,
        less_privileged=True,
        integrity=win32.LOW_INTEGRITY_RID,
        container_sid=sid,
        capabilities=capabilities,
        without_user=True,
        without_admins=True,
    )
    if facts != expected or not in_job:
        raise SentinelError(ErrorClass.SANDBOX_UNAVAILABLE, "Windows did not isolate the process as requested")


def _copy_plain_files(source: Path, target: Path) -> None:
    """Copy regular files only; a link in the input is an error, not something to follow."""
    for parent, directories, names in source.walk():
        for name in (*directories, *names):
            if (parent / name).is_symlink() or (parent / name).is_junction():
                raise SentinelError(ErrorClass.INVALID_INPUT, "the input contains a link")
        folder = target / parent.relative_to(source)
        for name in directories:
            (folder / name).mkdir()
        for name in names:
            (folder / name).write_bytes((parent / name).read_bytes())  # new files take the rights of the folder
