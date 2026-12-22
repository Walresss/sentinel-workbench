"""Entry point of the limited analyzer process (see ``analysis.process``): text in on stdin, JSON out on stdout.

Everything needed is imported first; then ``lock_down`` makes the interpreter refuse file, network, process, registry
and native-library access before the first byte of untrusted input is read. This is defence in depth for our own
pure-Python code, not a kernel boundary.
"""

from __future__ import annotations

import json
import sys
from dataclasses import asdict
from typing import Any

from sentinel.analysis.lexical import ENGINE_ID, ENGINE_VERSION, scan
from sentinel.core.errors import SentinelError

MAX_OBSERVATIONS = 5000
_BLOCKED = (
    "open",
    "import",
    "socket.",
    "subprocess.",
    "os.",
    "ctypes.",
    "winreg.",
    "shutil.",
    "_winapi.",
    "exec",
    "compile",
)


def lock_down() -> None:
    def hook(event: str, args: tuple[Any, ...]) -> None:
        if event.startswith(_BLOCKED):
            raise PermissionError(f"analyzer process: {event} is blocked")

    sys.addaudithook(hook)  # cannot be removed again for the lifetime of the process


def analyze(files: list[list[str]]) -> dict[str, Any]:
    reports: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    remaining = MAX_OBSERVATIONS
    truncated = False
    for path, text in files:
        try:
            report = scan(text)
        except SentinelError as exc:
            errors.append({"path": path, "error": exc.safe_message})
            continue
        if len(report.observations) > remaining:
            report.observations, truncated = report.observations[:remaining], True
        remaining -= len(report.observations)
        reports.append({"path": path, **asdict(report)})
    return {"files": reports, "file_errors": errors, "truncated": truncated}


def main() -> None:
    stdin, stdout = sys.stdin.buffer, sys.stdout.buffer
    json.dumps(json.loads('{"warm": ["up", 1.5]}'))  # load lazily imported codecs before locking down
    lock_down()
    request = json.loads(stdin.read())
    result: dict[str, Any] = {"engine": ENGINE_ID, "engine_version": ENGINE_VERSION}
    if request["op"] == "analyze":
        result |= analyze(request["files"])
    stdout.write(json.dumps(result).encode())
    stdout.flush()
