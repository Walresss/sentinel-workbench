"""argv validation for sandbox profiles: an allowlisted executable plus per-position argument patterns.

Commands are always argument lists handed to a process API without a shell; this validator additionally refuses
shell metacharacters, option smuggling and path traversal, so a profile cannot be turned into a general runner.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from sentinel.core.errors import ErrorClass, SentinelError

_FORBIDDEN = re.compile(r"[;&|`$<>\n\r\x00\\]|\.\./|^\.\.$")


@dataclass(frozen=True)
class ArgvProfile:
    profile_id: str
    executable: str
    arg_patterns: tuple[str, ...]  # full-match regexes; the last one may repeat if `repeat_last`
    repeat_last: bool = False
    max_args: int = 32

    @classmethod
    def exact(cls, profile_id: str, argv: tuple[str, ...]) -> ArgvProfile:
        """A profile that accepts exactly this argument list."""
        return cls(profile_id, argv[0], tuple(re.escape(a) for a in argv[1:]), max_args=len(argv))


def validate_argv(profile: ArgvProfile, argv: tuple[str, ...] | list[str]) -> None:
    if not argv or argv[0] != profile.executable:
        raise SentinelError(ErrorClass.INVALID_INPUT, f"profile {profile.profile_id}: executable not allowed")
    args = list(argv[1:])
    if len(args) > profile.max_args:
        raise SentinelError(ErrorClass.INVALID_INPUT, f"profile {profile.profile_id}: too many arguments")
    for index, arg in enumerate(args):
        if _FORBIDDEN.search(arg):
            raise SentinelError(ErrorClass.INVALID_INPUT, f"argument {index + 1} contains a forbidden character")
        if index < len(profile.arg_patterns):
            pattern = profile.arg_patterns[index]
        elif profile.repeat_last and profile.arg_patterns:
            pattern = profile.arg_patterns[-1]
        else:
            raise SentinelError(ErrorClass.INVALID_INPUT, f"profile {profile.profile_id}: unexpected argument")
        if not re.fullmatch(pattern, arg):
            raise SentinelError(ErrorClass.INVALID_INPUT, f"argument {index + 1} does not match the profile")
