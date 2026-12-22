"""Built-in job types.

- ``demo.echo``: harmless demonstration task. ``fail_times`` makes the first N attempts raise a
  TRANSIENT error *labelled as simulated* so retries can be observed; ``sleep_seconds`` makes it run long enough to
  observe cancellation, heartbeats and stalled-job recovery. It touches no network, files or external systems.
- ``analysis.lexical_scan``: the Windows-safe lexical Solidity scanner on inline source text.
"""

from __future__ import annotations

import time
from dataclasses import asdict
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from sentinel.analysis.lexical import scan
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.jobs.context import JobContext
from sentinel.jobs.types import JobType, register


class DemoEchoInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: str = Field(min_length=1, max_length=200)
    fail_times: int = Field(default=0, ge=0, le=5)
    sleep_seconds: float = Field(default=0.0, ge=0.0, le=30.0)


class DemoEchoOutput(BaseModel):
    echo: str
    attempt: int


def demo_echo(ctx: JobContext, payload: DemoEchoInput) -> DemoEchoOutput:
    if ctx.attempt_no <= payload.fail_times:
        raise SentinelError(
            ErrorClass.TRANSIENT, f"demo: simulated transient failure on attempt {ctx.attempt_no} (fail_times)"
        )
    deadline = time.monotonic() + payload.sleep_seconds
    while time.monotonic() < deadline:
        ctx.check_abort()
        time.sleep(min(0.2, max(deadline - time.monotonic(), 0)))
    ctx.check_abort()
    return DemoEchoOutput(echo=payload.message, attempt=ctx.attempt_no)


class LexicalScanInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    filename: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9_.\-/]+\.sol$")
    source: str = Field(min_length=1, max_length=256 * 1024)


def lexical_scan(ctx: JobContext, payload: LexicalScanInput) -> dict[str, Any]:
    ctx.check_abort()
    report = scan(payload.source)
    return {"filename": payload.filename, **asdict(report)}


DEMO_ECHO = register(
    JobType(
        name="demo.echo",
        input_model=DemoEchoInput,
        handler=demo_echo,
        queue="core",
        max_attempts=3,
        timeout_seconds=60,
        component_id="internal:demo-task",
    )
)

LEXICAL_SCAN = register(
    JobType(
        name="analysis.lexical_scan",
        input_model=LexicalScanInput,
        handler=lexical_scan,
        queue="core",
        max_attempts=1,
        timeout_seconds=60,
        component_id="internal:lexical-analyzer",
    )
)

# The other job types register on import as well.
import sentinel.jobs.ai  # noqa: E402
import sentinel.jobs.analysis  # noqa: E402
import sentinel.jobs.contracts  # noqa: E402
import sentinel.jobs.discovery  # noqa: E402
import sentinel.jobs.findings  # noqa: E402
import sentinel.jobs.small_projects  # noqa: E402
import sentinel.jobs.validation  # noqa: E402, F401
