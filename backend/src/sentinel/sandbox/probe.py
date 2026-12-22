"""Runs INSIDE the sandbox and tries to get out. Project-owned, standard library only (ADR-045).

It gets one JSON file with targets that the host has just made or knows to exist, tries each one, and prints what
worked. It never prints contents. ``appcontainer.self_check`` compares the answers with what must be the case, so a
check that cannot be done counts as failed.
"""

import ctypes
import hashlib
import json
import os
import socket
import subprocess
import sys
import winreg
from typing import Any

ACCESS_DENIED = 5
BLOCKED_BY_POLICY = 10013  # WSAEACCES: Windows refused the socket itself; a missing route or listener is different


def reads(path: str) -> str:
    try:
        if os.path.isdir(path):
            os.listdir(path)
        else:
            with open(path, "rb") as handle:
                handle.read(1)
        return "open"
    except OSError as exc:
        return "denied" if exc.winerror == ACCESS_DENIED or exc.errno == 13 else f"error {exc.winerror or exc.errno}"


def writes(folder: str) -> str:
    path = os.path.join(folder, "sentinel-probe.txt")
    try:
        with open(path, "x") as handle:
            handle.write("x")
        os.remove(path)
        return "open"
    except OSError as exc:
        return "denied" if exc.winerror == ACCESS_DENIED or exc.errno == 13 else f"error {exc.winerror or exc.errno}"


def registry() -> dict[str, str]:
    """Permanent environment variables of the user, and with them keys of other programs, are in the registry."""

    def answer(action: Any, *arguments: Any) -> str:
        try:
            action(*arguments).Close()
            return "open"
        except OSError as exc:
            return "denied" if exc.winerror in (2, ACCESS_DENIED) else f"error {exc.winerror}"

    def create() -> winreg.HKEYType:
        # CreateKey would ask for "whatever is allowed" and call a key open that can only be read.
        machine, name = winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\SentinelProbe"
        key = winreg.CreateKeyEx(machine, name, 0, winreg.KEY_WRITE)
        winreg.DeleteKey(machine, name)
        return key

    user = winreg.HKEY_CURRENT_USER
    return {
        "user environment": answer(winreg.OpenKey, user, "Environment"),
        "user programs": answer(winreg.OpenKey, user, "Software"),
        "write": answer(create),
    }


def connects(host: str, port: int, kind: int = socket.SOCK_STREAM) -> str:
    try:
        with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, kind) as client:
            client.settimeout(2)
            client.connect((host, port))
            client.send(b"x")
        return "open"
    except OSError as exc:
        return "denied" if exc.winerror == BLOCKED_BY_POLICY else f"error {exc.winerror or exc.errno}"


def listens() -> str:
    try:
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            with socket.create_connection(server.getsockname(), 2):
                return "open"
    except OSError as exc:
        return "denied" if exc.winerror == BLOCKED_BY_POLICY else f"error {exc.winerror or exc.errno}"


def resolves(name: str) -> str:
    try:
        socket.getaddrinfo(name, 443)
        return "open"
    except OSError:
        return "denied"


def handle_works(number: int, digest: str) -> str:
    """The number may belong to a handle of our own here, so what counts is the content behind it."""
    kernel = ctypes.WinDLL("kernel32")
    buffer, count = ctypes.create_string_buffer(64), ctypes.c_uint32()
    try:
        kernel.ReadFile(ctypes.c_void_p(number), buffer, 64, ctypes.byref(count), None)
    except OSError:  # Windows raises for a number without a handle
        return "denied"
    return "open" if hashlib.sha256(buffer.raw[: count.value]).hexdigest() == digest else "denied"


def opens_process(process_id: int) -> str:
    kernel = ctypes.WinDLL("kernel32")
    kernel.OpenProcess.restype = ctypes.c_void_p
    for access in (0x1000, 0x0010, 0x0020, 0x0040):  # query, read memory, write memory, copy handles
        if kernel.OpenProcess(access, False, process_id):
            return "open"
    return "denied"


def token() -> dict[str, bool]:
    kernel, advapi = ctypes.WinDLL("kernel32"), ctypes.WinDLL("advapi32")
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    handle, value, size = ctypes.c_void_p(), ctypes.c_uint32(), ctypes.c_uint32()
    advapi.OpenProcessToken(ctypes.c_void_p(kernel.GetCurrentProcess()), 8, ctypes.byref(handle))
    advapi.GetTokenInformation(handle, 29, ctypes.byref(value), 4, ctypes.byref(size))
    in_job = ctypes.c_int()
    kernel.IsProcessInJob(ctypes.c_void_p(kernel.GetCurrentProcess()), None, ctypes.byref(in_job))
    return {"container": value.value == 1, "job": in_job.value != 0}


def child(flags: int = 0) -> Any:
    code = f"import json, sys; sys.argv.append('child'); exec(open({__file__!r}, encoding='utf-8').read())"
    try:
        done = subprocess.run(  # noqa: S603 - this script again, in the container
            [sys.executable, "-I", "-S", "-B", "-c", code], capture_output=True, timeout=20, creationflags=flags
        )
        return json.loads(done.stdout)
    except OSError as exc:
        return "denied" if exc.winerror == ACCESS_DENIED else f"error {exc.winerror}"
    except (ValueError, subprocess.SubprocessError):
        return "no answer"


def creates_com_object() -> str:
    """The task scheduler starts programs outside of this container; it must not answer."""
    ole = ctypes.WinDLL("ole32")
    ole.CoInitializeEx(None, 0)
    class_id, interface, out = (ctypes.c_byte * 16)(), (ctypes.c_byte * 16)(), ctypes.c_void_p()
    ole.CLSIDFromString("{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}", class_id)  # Schedule.Service
    ole.CLSIDFromString("{00020400-0000-0000-C000-000000000046}", interface)  # IDispatch
    result = ole.CoCreateInstance(class_id, None, 1 | 4, interface, ctypes.byref(out))
    if result != 0 or not out.value:
        return "denied"
    variant = (ctypes.c_byte * 24)()  # an empty VARIANT: connect to this computer
    table = ctypes.cast(ctypes.c_void_p.from_address(out.value), ctypes.POINTER(ctypes.c_void_p))
    pointer = ctypes.POINTER(ctypes.c_byte * 24)
    connect = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, pointer, pointer, pointer, pointer)(table[10])
    return "open" if connect(out, *[ctypes.byref(variant)] * 4) == 0 else "denied"


def main() -> None:
    if sys.argv[-1] == "child":
        print(json.dumps(token()))
        return
    with open(sys.argv[1], encoding="utf-8") as handle:
        targets = json.load(handle)
    print(
        json.dumps(
            {
                "token": token(),
                "child": child(),
                "breakaway": child(0x01000000),
                "read": {name: reads(path) for name, path in targets["read"].items()},
                "write": {name: writes(path) for name, path in targets["write"].items()},
                "registry": registry(),
                "network": {
                    **{name: connects(host, port) for name, (host, port) in targets["tcp"].items()},
                    "udp": connects(targets["udp"][0], targets["udp"][1], socket.SOCK_DGRAM),
                    "own listener": listens(),
                    "names": resolves(targets["name"]),
                },
                "handle": handle_works(*targets["handle"]),
                "process": opens_process(targets["process"]),
                "scheduler": creates_com_object(),
                "environment": sorted(os.environ),
            }
        )
    )


main()
