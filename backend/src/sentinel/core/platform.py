"""Platform-specific behaviour, isolated here so Linux tiers need no core changes.

Verified facts (installed Procrastinate 3.12 source):
- psycopg's async mode cannot use Windows' default Proactor event loop; Procrastinate's own CLI switches to
  a selector event loop on Windows. We do the same for our worker entry point.
- Procrastinate skips signal handling on Windows ("does not work on Windows"), so a Windows worker has no
  graceful shutdown: stopping it can interrupt a running job. Stalled-job recovery handles that case.
"""

from __future__ import annotations

import asyncio
import os
import sys
from collections.abc import Callable, Coroutine
from typing import Any

IS_WINDOWS = os.name == "nt"


def supports_graceful_worker_shutdown() -> bool:
    return not IS_WINDOWS


def run_async[T](main: Callable[[], Coroutine[Any, Any, T]]) -> T:
    """Run a coroutine with an event loop that psycopg's async mode accepts on every platform."""
    if IS_WINDOWS:
        return asyncio.run(main(), loop_factory=asyncio.SelectorEventLoop)
    return asyncio.run(main())


def platform_summary() -> dict[str, str | bool]:
    return {
        "os": os.name,
        "platform": sys.platform,
        "python": sys.version.split()[0],
        "graceful_worker_shutdown": supports_graceful_worker_shutdown(),
    }
