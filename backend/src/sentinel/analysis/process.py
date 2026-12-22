"""Resource-limited child process for Sentinel's OWN analyzer code on Windows (ADR-039).

What this is: the parsing of untrusted source text runs outside the worker, in a separate Python process inside a
Windows Job Object. The kernel enforces memory, CPU time and "no child processes"; the parent enforces wall-clock
time, output size and cancellation. The child starts suspended and is resumed only after the limits are applied. It
gets an almost empty environment (no ``SENTINEL_*`` variables, so no credentials), an empty temporary working
directory, no site-packages and its input on stdin. ``sentinel.analysis.child`` then blocks file, network and process
access for itself before it reads any input.

What this is NOT: a sandbox for third-party tools, compilers or contract code. It runs as the same Windows user, and
the access block is enforced inside the interpreter, not by the kernel. Those tools stay restricted to the isolated
Linux tier (ADR-033/034); ``SandboxRunner`` remains the only way to run them and is still disabled here.
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.platform import IS_WINDOWS

SOURCE_ROOT = Path(__file__).resolve().parents[2]
ISOLATION = "limited_process"
_CREATE_SUSPENDED = 0x00000004
_STDERR_LIMIT = 64 * 1024


@dataclass(frozen=True)
class Limits:
    wall_seconds: float = 60.0
    cpu_seconds: float = 60.0
    memory_mb: int = 512
    processes: int = 1
    output_bytes: int = 20 * 1024 * 1024

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ProcessResult:
    exit_code: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool
    cancelled: bool
    output_truncated: bool
    duration_ms: int
    cpu_seconds: float
    peak_memory_bytes: int


class _BasicLimits(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("Basic", _BasicLimits),
        ("IoInfo", ctypes.c_uint64 * 6),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _Accounting(ctypes.Structure):
    _fields_ = [
        ("TotalUserTime", ctypes.c_int64),
        ("TotalKernelTime", ctypes.c_int64),
        ("ThisPeriodTotalUserTime", ctypes.c_int64),
        ("ThisPeriodTotalKernelTime", ctypes.c_int64),
        ("TotalPageFaultCount", ctypes.c_uint32),
        ("TotalProcesses", ctypes.c_uint32),
        ("ActiveProcesses", ctypes.c_uint32),
        ("TotalTerminatedProcesses", ctypes.c_uint32),
    ]


_ACCOUNTING_INFO, _EXTENDED_LIMIT_INFO = 1, 9
_LIMIT_FLAGS = (
    0x00000004  # JOB_TIME
    | 0x00000008  # ACTIVE_PROCESS
    | 0x00000100  # PROCESS_MEMORY
    | 0x00000400  # DIE_ON_UNHANDLED_EXCEPTION
    | 0x00002000  # KILL_ON_JOB_CLOSE
)


class _Job:
    """A Windows Job Object with the limits applied; closing it kills whatever still runs inside."""

    def __init__(self, limits: Limits) -> None:
        self._k32: Any = ctypes.WinDLL("kernel32", use_last_error=True)
        self._nt: Any = ctypes.WinDLL("ntdll")
        self._k32.CreateJobObjectW.restype = ctypes.c_void_p
        self.handle = ctypes.c_void_p(self._k32.CreateJobObjectW(None, None))
        info = _ExtendedLimits()
        info.Basic.LimitFlags = _LIMIT_FLAGS
        info.Basic.PerJobUserTimeLimit = int(limits.cpu_seconds * 10_000_000)
        info.Basic.ActiveProcessLimit = limits.processes
        info.ProcessMemoryLimit = limits.memory_mb * 1024 * 1024
        if not self.handle or not self._k32.SetInformationJobObject(
            self.handle, _EXTENDED_LIMIT_INFO, ctypes.byref(info), ctypes.sizeof(info)
        ):
            raise SentinelError(ErrorClass.TRANSIENT, "could not create the limited job for the analyzer process")

    def start(self, process_handle: int) -> None:
        """Apply the limits to the suspended process, then let it run."""
        handle = ctypes.c_void_p(process_handle)
        if not self._k32.AssignProcessToJobObject(self.handle, handle):
            raise SentinelError(ErrorClass.TRANSIENT, "could not apply resource limits to the analyzer process")
        if self._nt.NtResumeProcess(handle) != 0:
            raise SentinelError(ErrorClass.TRANSIENT, "could not start the analyzer process")

    def usage(self) -> tuple[float, int]:
        accounting, extended = _Accounting(), _ExtendedLimits()
        self._k32.QueryInformationJobObject(
            self.handle, _ACCOUNTING_INFO, ctypes.byref(accounting), ctypes.sizeof(accounting), None
        )
        self._k32.QueryInformationJobObject(
            self.handle, _EXTENDED_LIMIT_INFO, ctypes.byref(extended), ctypes.sizeof(extended), None
        )
        cpu = (accounting.TotalUserTime + accounting.TotalKernelTime) / 10_000_000
        return cpu, int(extended.PeakProcessMemoryUsed)

    def kill(self) -> None:
        self._k32.TerminateJobObject(self.handle, 1)

    def close(self) -> None:
        self._k32.CloseHandle(self.handle)


class _Reader(threading.Thread):
    """Drain a pipe up to a limit; beyond it, stop storing and signal so the process can be killed."""

    def __init__(self, pipe: Any, limit: int) -> None:
        super().__init__(daemon=True)
        self._pipe, self._limit = pipe, limit
        self.data = bytearray()
        self.overflow = threading.Event()

    def run(self) -> None:
        while chunk := self._pipe.read1(65536):
            room = self._limit - len(self.data)
            self.data += chunk[: max(room, 0)]
            if len(chunk) > room:
                self.overflow.set()


def limited_process_available() -> tuple[bool, str]:
    if not IS_WINDOWS:
        return False, "the limited analyzer process uses Windows Job Objects; other platforms are not implemented"
    return True, "Windows Job Object: memory, CPU, process count; parent: wall-clock, output size, cancellation"


def _interpreter() -> str:
    # The venv's python.exe is a launcher that starts the real interpreter as a second process; use that one directly.
    return str(getattr(sys, "_base_executable", None) or sys.executable)


def run_python(
    code: str, stdin: bytes, limits: Limits, *, should_abort: Callable[[], bool] = lambda: False
) -> ProcessResult:
    """Run project-owned ``code`` in the limited child. Callers pass constants, never content from a bundle."""
    available, reason = limited_process_available()
    if not available:
        raise SentinelError(ErrorClass.SANDBOX_UNAVAILABLE, reason)
    env = {k: os.environ[k] for k in ("SystemRoot", "SystemDrive") if k in os.environ}
    bootstrap = f"import sys; sys.path.insert(0, {str(SOURCE_ROOT)!r}); {code}"
    job = _Job(limits)
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="sentinel-analysis-", ignore_cleanup_errors=True) as workdir:
        try:
            process = subprocess.Popen(  # noqa: S603 - fixed interpreter and arguments, no shell
                [_interpreter(), "-I", "-S", "-B", "-X", "utf8", "-c", bootstrap],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=workdir,
                env=env,
                creationflags=_CREATE_SUSPENDED | getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except OSError as exc:
            job.close()
            raise SentinelError(
                ErrorClass.TRANSIENT, f"could not start the analyzer process ({type(exc).__name__})"
            ) from None
        timed_out = cancelled = False
        try:
            job.start(int(process._handle))  # type: ignore[attr-defined]
            out, err = _Reader(process.stdout, limits.output_bytes), _Reader(process.stderr, _STDERR_LIMIT)
            writer = threading.Thread(target=_feed, args=(process.stdin, stdin), daemon=True)
            for thread in (out, err, writer):
                thread.start()
            while process.poll() is None:
                if time.monotonic() - started > limits.wall_seconds:
                    timed_out = True
                elif should_abort():
                    cancelled = True
                if timed_out or cancelled or out.overflow.is_set():
                    job.kill()
                    break
                time.sleep(0.02)
            exit_code = process.wait(timeout=10)
            for thread in (out, err, writer):
                thread.join(timeout=5)
            cpu, peak = job.usage()
        finally:
            job.close()  # kills the process if anything above failed
            process.wait(timeout=10)
            for pipe in (process.stdin, process.stdout, process.stderr):
                if pipe is not None and not pipe.closed:
                    _quiet_close(pipe)
    return ProcessResult(
        exit_code=exit_code,
        stdout=bytes(out.data),
        stderr=bytes(err.data),
        timed_out=timed_out or (exit_code != 0 and not cancelled and cpu >= limits.cpu_seconds),
        cancelled=cancelled,
        output_truncated=out.overflow.is_set(),
        duration_ms=int((time.monotonic() - started) * 1000),
        cpu_seconds=round(cpu, 3),
        peak_memory_bytes=peak,
    )


def _feed(pipe: Any, data: bytes) -> None:
    try:
        pipe.write(data)
        pipe.close()
    except OSError:
        return  # the child exited or was killed before reading everything


def _quiet_close(pipe: Any) -> None:
    try:
        pipe.close()
    except OSError:
        return
