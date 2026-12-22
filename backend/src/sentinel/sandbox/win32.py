"""The few Windows calls behind the AppContainer runner (ADR-045). No policy here; see ``appcontainer``.

Every function raises ``SANDBOX_UNAVAILABLE`` if Windows refuses, so a caller can never go on with less protection.
"""

from __future__ import annotations

import ctypes
import os
import secrets
import subprocess
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinel.core.errors import ErrorClass, SentinelError

READ_EXECUTE = "0x1200a9"  # FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
MODIFY = "0x1301bf"  # read, write, execute, delete; not "change permissions" or "take ownership"
LOW_INTEGRITY_RID = 0x1000

_CREATE_SUSPENDED, _DETACHED_PROCESS = 0x00000004, 0x00000008
_CREATE_UNICODE_ENVIRONMENT, _EXTENDED_STARTUPINFO = 0x00000400, 0x00080000
_STARTF_USESTDHANDLES = 0x00000100
_ATTR_HANDLE_LIST, _ATTR_JOB_LIST, _ATTR_PACKAGES_POLICY = 0x20002, 0x2000D, 0x2000F
_OPT_OUT_OF_ALL_APPLICATION_PACKAGES = 1
_SE_GROUP_ENABLED = 0x00000004
_TOKEN_QUERY = 0x0008
_DISABLE_MAX_PRIVILEGE = 0x1
_USE_FOR_DENY_ONLY = 0x10
_PROCESS_DUP_HANDLE = 0x0040
_MOVE_WITH_SAME_ACCESS = 0x1 | 0x2
_TOKEN_USE = 0x0001 | 0x0002 | 0x0080 | _TOKEN_QUERY  # start a process with it, copy it, set defaults, read it
_TOKEN_GROUPS, _TOKEN_OWNER, _TOKEN_DEFAULT_DACL = 2, 4, 6
# Administrators, and "local account that is an administrator". Windows opens the user's registry to them as well.
_ADMINISTRATORS = ("S-1-5-32-544", "S-1-5-114")
_TOKEN_USER, _TOKEN_INTEGRITY, _TOKEN_LOGON, _TOKEN_IS_APPCONTAINER = 1, 25, 28, 29
_TOKEN_CAPABILITIES, _TOKEN_APPCONTAINER_SID, _TOKEN_SECURITY_ATTRIBUTES = 30, 31, 39
_LESS_PRIVILEGED = "WIN://NOALLAPPPKG"  # the mark of a container without the rights of "all application packages"
_BASIC_LIMITS, _UI_RESTRICTIONS, _EXTENDED_LIMITS, _CPU_RATE = 1, 4, 9, 15
_ALL_UI_RESTRICTIONS = 0xFF
_JOB_FLAGS = (
    0x00000004  # JOB_TIME
    | 0x00000008  # ACTIVE_PROCESS
    | 0x00000100  # PROCESS_MEMORY
    | 0x00000200  # JOB_MEMORY
    | 0x00000400  # DIE_ON_UNHANDLED_EXCEPTION
    | 0x00002000  # KILL_ON_JOB_CLOSE; breaking away is not allowed, because no flag here allows it
)


class _SidAndAttributes(ctypes.Structure):
    _fields_ = [("sid", ctypes.c_void_p), ("attributes", ctypes.c_uint32)]


class _SecurityCapabilities(ctypes.Structure):
    _fields_ = [
        ("package_sid", ctypes.c_void_p),
        ("capabilities", ctypes.c_void_p),
        ("count", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
    ]


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [("length", ctypes.c_uint32), ("descriptor", ctypes.c_void_p), ("inherit", ctypes.c_int)]


class _StartupInfo(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("reserved", ctypes.c_wchar_p),
        ("desktop", ctypes.c_wchar_p),
        ("title", ctypes.c_wchar_p),
        ("position", ctypes.c_uint32 * 7),  # x, y, sizes, character counts, fill attribute
        ("flags", ctypes.c_uint32),
        ("show", ctypes.c_uint16),
        ("reserved2_size", ctypes.c_uint16),
        ("reserved2", ctypes.c_void_p),
        ("stdin", ctypes.c_void_p),
        ("stdout", ctypes.c_void_p),
        ("stderr", ctypes.c_void_p),
        ("attributes", ctypes.c_void_p),  # STARTUPINFOEX
    ]


class _ProcessInformation(ctypes.Structure):
    _fields_ = [
        ("process", ctypes.c_void_p),
        ("thread", ctypes.c_void_p),
        ("process_id", ctypes.c_uint32),
        ("thread_id", ctypes.c_uint32),
    ]


class _Basic(ctypes.Structure):
    _fields_ = [
        ("process_time", ctypes.c_int64),
        ("job_time", ctypes.c_int64),
        ("flags", ctypes.c_uint32),
        ("min_working_set", ctypes.c_size_t),
        ("max_working_set", ctypes.c_size_t),
        ("active_processes", ctypes.c_uint32),
        ("affinity", ctypes.c_size_t),
        ("priority", ctypes.c_uint32),
        ("scheduling", ctypes.c_uint32),
    ]


class _Extended(ctypes.Structure):
    _fields_ = [
        ("basic", _Basic),
        ("io", ctypes.c_uint64 * 6),
        ("process_memory", ctypes.c_size_t),
        ("job_memory", ctypes.c_size_t),
        ("peak_process_memory", ctypes.c_size_t),
        ("peak_job_memory", ctypes.c_size_t),
    ]


class _CpuRate(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint32), ("rate", ctypes.c_uint32)]


class _Accounting(ctypes.Structure):
    _fields_ = [
        ("user_time", ctypes.c_int64),
        ("kernel_time", ctypes.c_int64),
        ("period_user", ctypes.c_int64),
        ("period_kernel", ctypes.c_int64),
        ("page_faults", ctypes.c_uint32),
        ("total", ctypes.c_uint32),
        ("active", ctypes.c_uint32),
        ("terminated", ctypes.c_uint32),
    ]


class _Libraries:
    """Loaded on first use, so that importing this module works on every system."""

    def __init__(self) -> None:
        def load(name: str) -> Any:
            return ctypes.WinDLL(name, use_last_error=True)

        self.kernel, self.base, self.advapi = load("kernel32"), load("kernelbase"), load("advapi32")
        self.userenv, self.ntdll = load("userenv"), load("ntdll")
        self.kernel.CreateJobObjectW.restype = ctypes.c_void_p
        self.kernel.GetCurrentProcess.restype = ctypes.c_void_p
        self.kernel.DuplicateHandle.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int,
            ctypes.c_uint32,
        ]  # fmt: skip
        self.kernel.LocalFree.argtypes = [ctypes.c_void_p]
        self.advapi.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
        self.advapi.GetSidSubAuthority.restype = ctypes.POINTER(ctypes.c_uint32)
        self.advapi.GetSidSubAuthority.argtypes = [ctypes.c_void_p, ctypes.c_uint32]


_loaded: _Libraries | None = None


def _dll() -> _Libraries:
    global _loaded
    _loaded = _loaded or _Libraries()
    return _loaded


def refused(what: str) -> SentinelError:
    code = getattr(ctypes, "get_last_error", lambda: 0)()
    return SentinelError(ErrorClass.SANDBOX_UNAVAILABLE, f"the isolation could not be set up: {what} (Windows {code})")


# --- identities ---------------------------------------------------------------------------------------------------


def _text(sid: int | None) -> str:
    out = ctypes.c_wchar_p()
    if not sid or not _dll().advapi.ConvertSidToStringSidW(ctypes.c_void_p(sid), ctypes.byref(out)):
        raise refused("reading an identity")
    value = str(out.value)
    _dll().kernel.LocalFree(ctypes.cast(out, ctypes.c_void_p))
    return value


def _sid(text: str) -> ctypes.c_void_p:
    out = ctypes.c_void_p()
    if not _dll().advapi.ConvertStringSidToSidW(text, ctypes.byref(out)):
        raise refused("using an identity")
    return out


def new_container_sid() -> str:
    """An identity for one run that nothing else has. Windows needs no registration, only the form ``S-1-15-2-…``."""
    return "S-1-15-2-" + "-".join(str(secrets.randbits(32)) for _ in range(7))


def capability_sid(name: str) -> str:
    """The identity of a capability of our own. It opens only what we give it in an access list."""
    groups, sids = ctypes.POINTER(ctypes.c_void_p)(), ctypes.POINTER(ctypes.c_void_p)()
    group_count, count = ctypes.c_uint32(), ctypes.c_uint32()
    if not _dll().base.DeriveCapabilitySidsFromName(
        name, ctypes.byref(groups), ctypes.byref(group_count), ctypes.byref(sids), ctypes.byref(count)
    ):
        raise refused("naming a capability")
    text = _text(sids[0])
    for array, size in ((groups, group_count.value), (sids, count.value)):
        for index in range(size):
            _dll().kernel.LocalFree(array[index])
        _dll().kernel.LocalFree(ctypes.cast(array, ctypes.c_void_p))
    return text


def _query(token: ctypes.c_void_p, kind: int) -> Any:
    size = ctypes.c_uint32()
    _dll().advapi.GetTokenInformation(token, kind, None, 0, ctypes.byref(size))
    buffer = ctypes.create_string_buffer(max(size.value, 8))
    if not _dll().advapi.GetTokenInformation(token, kind, buffer, len(buffer), ctypes.byref(size)):
        raise refused("reading the token")
    return buffer


def _attributes(token: ctypes.c_void_p) -> bytes:
    """The security attributes of a token as Windows lays them out; only their names are looked at."""
    size = ctypes.c_uint32()
    query = _dll().ntdll.NtQueryInformationToken
    query(token, _TOKEN_SECURITY_ATTRIBUTES, None, 0, ctypes.byref(size))
    buffer = ctypes.create_string_buffer(max(size.value, 8))
    if query(token, _TOKEN_SECURITY_ATTRIBUTES, buffer, len(buffer), ctypes.byref(size)) != 0:
        raise refused("reading the attributes of the token")
    return buffer.raw


def _token(process: ctypes.c_void_p, access: int = _TOKEN_QUERY) -> ctypes.c_void_p:
    token = ctypes.c_void_p()
    if not _dll().advapi.OpenProcessToken(process, access, ctypes.byref(token)):
        raise refused("opening the token")
    return token


def user_sid() -> str:
    token = _token(ctypes.c_void_p(_dll().kernel.GetCurrentProcess()))
    try:
        user = _query(token, _TOKEN_USER)  # the identity points into this buffer
        return _text(_SidAndAttributes.from_buffer(user).sid)
    finally:
        _dll().kernel.CloseHandle(token)


def logon_sid() -> str:
    """The identity of this sign-in to Windows; no other account and no later sign-in has it."""
    token = _token(ctypes.c_void_p(_dll().kernel.GetCurrentProcess()))
    try:
        groups = _query(token, _TOKEN_LOGON)
        return _text(_SidAndAttributes.from_buffer(groups, ctypes.sizeof(ctypes.c_void_p)).sid)
    finally:
        _dll().kernel.CloseHandle(token)


@dataclass(frozen=True)
class TokenFacts:
    """What Windows says about a process, read from the process and not from our request."""

    app_container: bool
    less_privileged: bool
    integrity: int
    container_sid: str
    capabilities: tuple[str, ...]
    without_user: bool  # the user's identity can only be refused access
    without_admins: bool  # the same for the groups of administrators


def _entries(buffer: Any) -> Any:
    """A list of identities as Windows lays it out: a count, then the entries. They point into the buffer."""
    count = ctypes.c_uint32.from_buffer(buffer).value
    return (_SidAndAttributes * count).from_buffer(buffer, ctypes.sizeof(ctypes.c_void_p)) if count else ()


def token_facts(process: int) -> TokenFacts:
    token = _token(ctypes.c_void_p(process))
    try:
        is_container = ctypes.c_uint32.from_buffer(_query(token, _TOKEN_IS_APPCONTAINER)).value != 0
        label = _query(token, _TOKEN_INTEGRITY)
        sid = ctypes.c_void_p(_SidAndAttributes.from_buffer(label).sid)
        last = _dll().advapi.GetSidSubAuthorityCount(sid)[0] - 1
        integrity = int(_dll().advapi.GetSidSubAuthority(sid, last)[0])
        user = _SidAndAttributes.from_buffer(_query(token, _TOKEN_USER)).attributes
        without_user = bool(user & _USE_FOR_DENY_ONLY)
        groups = _query(token, _TOKEN_GROUPS)
        without_admins = not any(
            entry.attributes & _SE_GROUP_ENABLED and _text(entry.sid) in _ADMINISTRATORS for entry in _entries(groups)
        )
        if not is_container:
            return TokenFacts(False, False, integrity, "", (), without_user, without_admins)
        package = _query(token, _TOKEN_APPCONTAINER_SID)
        package_sid = ctypes.c_void_p.from_buffer(package).value
        capabilities = _query(token, _TOKEN_CAPABILITIES)
        return TokenFacts(
            app_container=True,
            less_privileged=_LESS_PRIVILEGED.encode("utf-16-le") in _attributes(token),
            integrity=integrity,
            container_sid=_text(package_sid),
            capabilities=tuple(sorted(_text(entry.sid) for entry in _entries(capabilities))),
            without_user=without_user,
            without_admins=without_admins,
        )
    finally:
        _dll().kernel.CloseHandle(token)


# --- folders ------------------------------------------------------------------------------------------------------


def create_private_directory(path: Path, grants: Mapping[str, str], *, lasting: bool = False) -> None:
    """A new folder that only this account, the system and ``grants`` (identity -> rights) can open.

    The access list is set when the folder is created and does not inherit from above; everything put inside gets it.

    Windows asks twice before a container may open something: for the identity of the container, which ``grants``
    names, and for the account behind it. The user is disabled in the token of a container, so the logon session
    stands in for the account. A ``lasting`` folder is used in later sessions as well; there the group "Users" stands
    in, so other accounts of this computer can read it too. It must hold public files only.
    """
    entries = {user_sid(): "FA", "SY": "FA", **grants}
    if lasting:
        entries["BU"] = READ_EXECUTE
    elif grants:
        entries[logon_sid()] = MODIFY if MODIFY in grants.values() else READ_EXECUTE
    text = "D:PAI" + "".join(f"(A;OICI;{rights};;;{sid})" for sid, rights in entries.items())
    descriptor = ctypes.c_void_p()
    if not _dll().advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(text, 1, ctypes.byref(descriptor), None):
        raise refused("describing access rights")
    try:
        attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, 0)
        if not _dll().kernel.CreateDirectoryW(str(path), ctypes.byref(attributes)):
            raise refused("creating a private folder")
    finally:
        _dll().kernel.LocalFree(descriptor)


# --- limits -------------------------------------------------------------------------------------------------------


class Job:
    """A Windows Job Object with its limits applied; closing it kills whatever still runs inside."""

    def __init__(self, *, cpu_seconds: float, memory_mb: int, processes: int, cpus: float | None = None) -> None:
        kernel = _dll().kernel
        self.handle = ctypes.c_void_p(kernel.CreateJobObjectW(None, None))
        info = _Extended()
        info.basic.flags = _JOB_FLAGS
        info.basic.job_time = int(cpu_seconds * 10_000_000)
        info.basic.active_processes = processes
        info.process_memory = info.job_memory = memory_mb * 1024 * 1024
        ui = ctypes.c_uint32(_ALL_UI_RESTRICTIONS)
        settings: list[tuple[int, Any]] = [(_EXTENDED_LIMITS, info), (_UI_RESTRICTIONS, ui)]
        if cpus is not None:
            share = min(cpus / (os.cpu_count() or 1), 1.0)
            settings.append((_CPU_RATE, _CpuRate(0x1 | 0x4, max(1, int(share * 10_000)))))  # enabled, hard limit
        for kind, value in settings:
            if not self.handle or not kernel.SetInformationJobObject(
                self.handle, kind, ctypes.byref(value), ctypes.sizeof(value)
            ):
                raise refused("setting resource limits")
        applied = _Extended()
        self._query(_EXTENDED_LIMITS, applied)
        if (applied.basic.flags, applied.basic.active_processes, applied.job_memory, applied.basic.job_time) != (
            info.basic.flags, info.basic.active_processes, info.job_memory, info.basic.job_time,
        ):  # fmt: skip
            raise refused("checking resource limits")

    @property
    def number(self) -> int:
        return int(self.handle.value or 0)

    def _query(self, kind: int, value: Any) -> None:
        if not _dll().kernel.QueryInformationJobObject(
            self.handle, kind, ctypes.byref(value), ctypes.sizeof(value), None
        ):
            raise refused("reading the job")

    def usage(self) -> tuple[float, int]:
        """(CPU seconds, highest memory of the whole job in bytes)"""
        accounting, extended = _Accounting(), _Extended()
        self._query(_BASIC_LIMITS, accounting)
        self._query(_EXTENDED_LIMITS, extended)
        # Windows also counts a request that it refused, so the value can be above the limit.
        peak = min(int(extended.peak_job_memory), int(extended.job_memory))
        return (accounting.user_time + accounting.kernel_time) / 10_000_000, peak

    def active(self) -> int:
        accounting = _Accounting()
        self._query(_BASIC_LIMITS, accounting)
        return int(accounting.active)

    def contains(self, process: int) -> bool:
        inside = ctypes.c_int()
        done = _dll().kernel.IsProcessInJob(ctypes.c_void_p(process), self.handle, ctypes.byref(inside))
        return bool(done and inside.value)

    def kill(self) -> None:
        _dll().kernel.TerminateJobObject(self.handle, 1)

    def close(self) -> None:
        if self.handle:
            _dll().kernel.CloseHandle(self.handle)
            self.handle = ctypes.c_void_p()


# --- processes ----------------------------------------------------------------------------------------------------


class Child:
    """A process that was created suspended. It runs only after ``resume``."""

    def __init__(self, process: int, thread: int) -> None:
        self.handle, self._thread = process, thread

    def resume(self) -> None:
        if _dll().kernel.ResumeThread(ctypes.c_void_p(self._thread)) == 0xFFFFFFFF:
            raise refused("starting the process")

    def wait(self, milliseconds: int) -> int | None:
        """The exit code, or None while the process runs."""
        if _dll().kernel.WaitForSingleObject(ctypes.c_void_p(self.handle), milliseconds) != 0:
            return None
        code = ctypes.c_uint32()
        _dll().kernel.GetExitCodeProcess(ctypes.c_void_p(self.handle), ctypes.byref(code))
        return int(code.value)

    def close(self) -> None:
        for handle in (self._thread, self.handle):
            _dll().kernel.CloseHandle(ctypes.c_void_p(handle))


def _environment(env: Mapping[str, str]) -> Any:
    text = "".join(f"{k}={v}\0" for k, v in sorted(env.items(), key=lambda item: item[0].upper())) + "\0"
    return ctypes.create_unicode_buffer(text, len(text))


@contextmanager
def _attribute_list(wanted: Sequence[tuple[int, Any]]) -> Iterator[int | None]:
    kernel, size = _dll().kernel, ctypes.c_size_t()
    kernel.InitializeProcThreadAttributeList(None, len(wanted), 0, ctypes.byref(size))
    buffer = ctypes.create_string_buffer(size.value)
    if not kernel.InitializeProcThreadAttributeList(buffer, len(wanted), 0, ctypes.byref(size)):
        raise refused("preparing the process")
    try:
        for kind, value in wanted:
            if not kernel.UpdateProcThreadAttribute(
                buffer, 0, ctypes.c_size_t(kind), ctypes.byref(value), ctypes.c_size_t(ctypes.sizeof(value)), None, None
            ):
                raise refused("preparing the process")
        yield ctypes.cast(buffer, ctypes.c_void_p).value
    finally:
        kernel.DeleteProcThreadAttributeList(buffer)


def _nobody(token: ctypes.c_void_p) -> ctypes.c_void_p:
    """The same token without the user and without administrators: they can only be refused access, never given it.

    What is readable for the user alone (profile, registry, project files) is then closed twice: for the container
    and for the identity behind it. Access has to come from the logon session or from a group like "Users".
    """
    user, out = _query(token, _TOKEN_USER), ctypes.c_void_p()
    owner = ctypes.c_void_p(_SidAndAttributes.from_buffer(user).sid)
    # Started as administrator, new objects would belong to that group, which can own nothing once it is disabled.
    if not _dll().advapi.SetTokenInformation(token, _TOKEN_OWNER, ctypes.byref(owner), ctypes.sizeof(owner)):
        raise refused("naming the owner of new objects")
    admins = [_sid(sid) for sid in _ADMINISTRATORS]  # Windows ignores an identity that the token does not hold
    entries = [_SidAndAttributes(sid.value, 0) for sid in (owner, *admins)]
    disabled = (_SidAndAttributes * len(entries))(*entries)
    if not _dll().advapi.CreateRestrictedToken(
        token, _DISABLE_MAX_PRIVILEGE, len(entries), disabled, 0, None, 0, None, ctypes.byref(out)
    ):
        raise refused("taking the user out of the token")
    return out


def _open_to_the_session(token: ctypes.c_void_p) -> None:
    """New processes and tokens admit the logon session too. Without the user, a process could not open itself.

    A process of another container still cannot open them: Windows also asks for the identity of the container.
    """
    descriptor, acl = ctypes.c_void_p(), ctypes.c_void_p()
    present, defaulted = ctypes.c_int(), ctypes.c_int()
    text = "D:" + "".join(f"(A;;GA;;;{sid})" for sid in (user_sid(), "SY", logon_sid()))
    if not _dll().advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(text, 1, ctypes.byref(descriptor), None):
        raise refused("describing access rights")
    try:
        if not _dll().advapi.GetSecurityDescriptorDacl(
            descriptor, ctypes.byref(present), ctypes.byref(acl), ctypes.byref(defaulted)
        ) or not _dll().advapi.SetTokenInformation(token, _TOKEN_DEFAULT_DACL, ctypes.byref(acl), ctypes.sizeof(acl)):
            raise refused("setting access rights")
    finally:
        _dll().kernel.LocalFree(descriptor)


def _give(handle: int | None, owner: int) -> int:
    out, kernel = ctypes.c_void_p(), _dll().kernel
    own = ctypes.c_void_p(kernel.GetCurrentProcess())
    if not kernel.DuplicateHandle(own, handle, owner, ctypes.byref(out), 0, False, _MOVE_WITH_SAME_ACCESS):
        raise refused("handing the process over")
    return int(out.value or 0)


def inheritable_self() -> int:
    """A handle to this process that a broker can use to hand something over. The caller closes it."""
    out, kernel = ctypes.c_void_p(), _dll().kernel
    own = ctypes.c_void_p(kernel.GetCurrentProcess())
    if not kernel.DuplicateHandle(own, own, own, ctypes.byref(out), _PROCESS_DUP_HANDLE, True, 0):
        raise refused("preparing the broker")
    return int(out.value or 0)


def close(handle: int) -> None:
    _dll().kernel.CloseHandle(ctypes.c_void_p(handle))


def create_isolated(
    argv: Sequence[str],
    *,
    cwd: str,
    env: Mapping[str, str],
    container: str,
    capabilities: Iterable[str],
    job: int,
    streams: Sequence[int],
    owner: int,
) -> tuple[int, int]:
    """Runs in the broker: create ``argv`` stopped, in an AppContainer without the user, in ``job``.

    Only the three ``streams`` and ``env`` are passed on. Returns the handles of the process and its thread as they
    are valid in ``owner``, the worker, which then checks what was created before it lets it run.
    """
    kernel = _dll().kernel
    package = _sid(container)
    caps = [_sid(c) for c in capabilities]
    own, token = _token(ctypes.c_void_p(kernel.GetCurrentProcess()), _TOKEN_USE), ctypes.c_void_p()
    _open_to_the_session(own)  # the broker's own token; its copies take this over
    nobody = _nobody(own)
    try:
        groups = (_SidAndAttributes * max(len(caps), 1))()
        for index, cap in enumerate(caps):
            groups[index] = _SidAndAttributes(cap.value, _SE_GROUP_ENABLED)
        array = ctypes.cast(groups, ctypes.c_void_p) if caps else None  # Windows wants no list, not an empty one
        security = _SecurityCapabilities(package.value, array, len(caps), 0)
        # Made directly and not by CreateProcess, which would want a container profile registered for the user.
        if not _dll().base.CreateAppContainerToken(nobody, ctypes.byref(security), ctypes.byref(token)):
            raise refused("making the container token")
        distinct = sorted(set(streams))  # Windows refuses a list that names a handle twice
        handles = (ctypes.c_void_p * len(distinct))(*distinct)
        jobs = (ctypes.c_void_p * 1)(job)
        policy = ctypes.c_uint32(_OPT_OUT_OF_ALL_APPLICATION_PACKAGES)
        wanted: list[tuple[int, Any]] = [
            (_ATTR_HANDLE_LIST, handles),
            (_ATTR_JOB_LIST, jobs),
            (_ATTR_PACKAGES_POLICY, policy),
        ]
        with _attribute_list(wanted) as attributes:
            startup = _StartupInfo()
            startup.cb, startup.flags = ctypes.sizeof(_StartupInfo), _STARTF_USESTDHANDLES
            startup.stdin, startup.stdout, startup.stderr = streams
            startup.attributes = attributes
            info = _ProcessInformation()
            command = ctypes.create_unicode_buffer(subprocess.list2cmdline(argv))
            if not _dll().advapi.CreateProcessAsUserW(
                token, str(argv[0]), command, None, None, True,
                _CREATE_SUSPENDED | _DETACHED_PROCESS | _CREATE_UNICODE_ENVIRONMENT | _EXTENDED_STARTUPINFO,
                _environment(env), cwd, ctypes.byref(startup), ctypes.byref(info),
            ):  # fmt: skip
                raise refused("creating the process")
            created = [_give(handle, owner) for handle in (info.process, info.thread)]
            return created[0], created[1]
    finally:
        for handle in (token, nobody, own):
            kernel.CloseHandle(handle)
        for sid in (package, *caps):
            kernel.LocalFree(sid)
