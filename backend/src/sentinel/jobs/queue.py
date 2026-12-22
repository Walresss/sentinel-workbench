"""Procrastinate app, the two transport tasks, and transactional deferral.

Every application job is executed through the single task ``sentinel.run_job(job_id)``; Procrastinate's own retry
is not used (our wrapper never raises), so retries, timeouts and cancellation follow the application state machine.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, cast

import psycopg
from procrastinate import App, JobContext, PsycopgConnector, sql
from sqlalchemy.orm import Session

from sentinel.core.config import Settings
from sentinel.db.models import Job

RUN_JOB_TASK = "sentinel.run_job"
RECOVER_TASK = "sentinel.recover_stalled"
CAMPAIGN_TICK_TASK = "sentinel.campaign_scheduler"

# One process-wide app. Its own connector is only opened by the worker (`worker_connector` via
# `app.replace_connector`). API, CLI and recovery code never use it: every deferral and cancellation runs on the
# caller's SQLAlchemy transaction connection (`connection=`), so it commits or rolls back with the `job` row.
app = App(connector=PsycopgConnector())


@app.task(name=RUN_JOB_TASK, queue="core", pass_context=True)
async def run_job(context: JobContext, job_id: str) -> None:
    from sentinel.jobs.executor import execute_job

    await execute_job(job_id=job_id, procrastinate_job_id=context.job.id, worker_name=context.worker_name)


@app.periodic(cron="* * * * *", periodic_id="stalled-recovery")
@app.task(name=RECOVER_TASK, queue="maintenance")
async def recover_stalled(timestamp: int) -> None:
    from sentinel.jobs.executor import run_recovery

    await run_recovery()


@app.periodic(cron="* * * * *", periodic_id="campaign-scheduler")
@app.task(name=CAMPAIGN_TICK_TASK, queue="maintenance")
async def campaign_scheduler(timestamp: int) -> None:
    from sentinel.jobs.discovery import run_campaign_tick

    await run_campaign_tick()


def deferral_app() -> App:
    """The app used to defer/cancel on an explicit connection (no pool of its own is ever opened)."""
    return app


def worker_connector(settings: Settings) -> PsycopgConnector:
    return PsycopgConnector(conninfo=settings.libpq_url, kwargs={"application_name": "sentinel-worker"})


def driver_connection(session: Session) -> psycopg.Connection[Any]:
    """The psycopg connection under the session's current transaction."""
    return cast("psycopg.Connection[Any]", session.connection().connection.driver_connection)


def defer_in_transaction(session: Session, queue_app: App, job: Job, *, schedule_at: datetime | None = None) -> int:
    """Insert the Procrastinate job on the same connection/transaction as the ``job`` row change."""
    deferrer = queue_app.configure_task(
        RUN_JOB_TASK,
        queue=job.pool,
        priority=job.priority,
        schedule_at=schedule_at,
        connection=driver_connection(session),
    )
    procrastinate_job_id = deferrer.defer(job_id=str(job.id))
    job.procrastinate_job_id = procrastinate_job_id
    return procrastinate_job_id


def close_transport_job(session: Session, procrastinate_job_id: int | None) -> None:
    """Mark a dead worker's Procrastinate row failed (same transaction) so it does not stay 'doing' forever."""
    if procrastinate_job_id is None:
        return
    conn = driver_connection(session)
    row = conn.execute("SELECT status FROM procrastinate_jobs WHERE id = %s", (procrastinate_job_id,)).fetchone()
    if row is not None and row[0] in ("doing", "todo"):
        conn.execute(
            sql.queries["finish_job"],
            {"job_id": procrastinate_job_id, "status": "failed", "delete_job": False},
        )
