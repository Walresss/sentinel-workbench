"""Background worker entry point: ``python -m sentinel.worker``.

Windows notes (KL-034):
- psycopg's async mode needs a selector event loop on Windows; ``core.platform.run_async`` provides it.
- Procrastinate cannot install signal handlers on Windows, so Ctrl+C / closing the window stops the worker
  immediately. A job interrupted that way stays RUNNING until stalled-job recovery (running every minute in any
  worker on the ``maintenance`` queue) re-queues it after ``SENTINEL_JOB_STALL_TIMEOUT_SECONDS``.
- When the connection to the database is lost, Procrastinate ends its worker. ``keep_running`` starts it again until the
  database answers; jobs wait in the queue meanwhile. A worker that never reached the database ends with the error.
- The worker never listens on the ``exec`` queue while isolated execution is disabled (enforced by Settings).
"""

from __future__ import annotations

import argparse
import logging
import time
from collections.abc import Callable

import psycopg
from procrastinate.exceptions import ConnectorException

import sentinel.jobs.builtin  # noqa: F401 - registers job types
from sentinel.core.config import get_settings
from sentinel.core.logging import configure_logging
from sentinel.core.platform import platform_summary, run_async, supports_graceful_worker_shutdown
from sentinel.db.session import make_engine, make_session_factory
from sentinel.jobs.executor import WorkerRuntime, set_runtime
from sentinel.jobs.queue import app, worker_connector

logger = logging.getLogger("sentinel.worker")
RECONNECT_SECONDS = 5


def keep_running(
    once: Callable[[], None],
    *,
    reached: Callable[[], bool],
    ends_when_done: bool,
    gives_up: bool,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Runs the worker again after a lost database, however long that takes.

    A server that is still away shows as OperationalError (the new pool waits 30 seconds in vain), a connection lost in
    the middle of the work as ConnectorException. Without signals (Windows) a worker that was not asked to end when idle
    also returns without an error only because of a failure.
    """
    while True:
        try:
            once()
            if ends_when_done:
                return
        except (ConnectorException, psycopg.OperationalError):
            if gives_up or not reached():
                raise
        logger.warning("connection to the database lost; trying again", extra={"in_s": RECONNECT_SECONDS})
        sleep(RECONNECT_SECONDS)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="PROJECT SENTINEL background worker")
    parser.add_argument("--name", help="worker name (default: SENTINEL_WORKER_NAME)")
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--burst", action="store_true", help="exit when the queues are empty (tests/maintenance)")
    args = parser.parse_args(argv)

    settings = get_settings()
    configure_logging(settings.log_level, json_output=settings.log_json)
    engine = make_engine(settings)
    name = args.name or settings.worker_name
    logger.info(
        "worker starting",
        extra={"worker": name, "queues": list(settings.worker_queues), **platform_summary()},
    )
    if not supports_graceful_worker_shutdown():
        logger.warning(
            "graceful shutdown is not supported on this platform: stopping the worker interrupts running jobs; "
            "stalled-job recovery re-queues them (KL-034)"
        )

    reached = False

    async def _run() -> None:
        nonlocal reached
        async with app.open_async():
            reached = True
            await app.run_worker_async(
                queues=list(settings.worker_queues),
                name=name,
                concurrency=args.concurrency,
                wait=not args.burst,
                fetch_job_polling_interval=settings.worker_fetch_interval_seconds,
                delete_jobs="never",
            )

    def _once() -> None:
        # A connector whose pool failed to open cannot be opened again, so every attempt gets a new one.
        with app.replace_connector(worker_connector(settings)) as queue_app:
            set_runtime(WorkerRuntime(settings=settings, factory=make_session_factory(engine), queue_app=queue_app))
            run_async(_run)

    try:
        keep_running(
            _once, reached=lambda: reached, ends_when_done=args.burst or supports_graceful_worker_shutdown(),
            gives_up=args.burst,
        )  # fmt: skip
    finally:
        set_runtime(None)
        engine.dispose()


if __name__ == "__main__":
    main()
