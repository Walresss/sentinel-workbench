"""End-to-end with a real ``python -m sentinel.worker`` process and the real API (TestClient) on PostgreSQL."""

from __future__ import annotations

import socket
import subprocess
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from sentinel.core.config import BACKEND_ROOT, Settings
from sentinel.db.session import transaction
from sentinel.jobs.recovery import recover

from .conftest import PYTHON, LoggedIn, WorkerProcess, wait_for, worker_env

pytestmark = pytest.mark.integration
TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "CANCELLED", "BLOCKED"}


def get_job(user: LoggedIn, job_id: str) -> dict[str, Any]:
    response = user.client.get(f"/api/v1/jobs/{job_id}")
    assert response.status_code == 200
    body: dict[str, Any] = response.json()
    return body


def wait_state(user: LoggedIn, job_id: str, states: set[str], timeout: float = 45) -> dict[str, Any]:
    result: dict[str, Any] = wait_for(lambda: (j := get_job(user, job_id))["state"] in states and j, timeout=timeout)
    return result


def submit(user: LoggedIn, path: str, body: dict[str, Any]) -> str:
    response = user.post(path, json=body)
    assert response.status_code == 201, response.text
    assert response.json()["state"] == "QUEUED"
    job_id: str = response.json()["id"]
    return job_id


def test_demo_job_runs_retries_and_fails_honestly(
    login: Callable[[str], LoggedIn], start_worker: Callable[[str], WorkerProcess], settings: Settings
) -> None:
    worker = start_worker("e2e-worker")
    user = login("analyst")
    ok = submit(user, "/api/v1/jobs/demo", {"message": "hello from windows"})
    retried = submit(user, "/api/v1/jobs/demo", {"message": "retry me", "fail_times": 2})
    exhausted = submit(user, "/api/v1/jobs/demo", {"message": "never works", "fail_times": 5})

    done = wait_state(user, ok, TERMINAL)
    assert done["state"] == "SUCCEEDED"
    assert done["result"]["output"] == {"echo": "hello from windows", "attempt": 1}
    assert [e["to_state"] for e in done["events"]] == ["PENDING", "QUEUED", "RUNNING", "SUCCEEDED"]
    assert done["events"][-1]["worker_id"] == "e2e-worker"

    done = wait_state(user, retried, TERMINAL)
    assert done["state"] == "SUCCEEDED" and done["attempt_count"] == 3
    states = [e["to_state"] for e in done["events"]]
    assert states.count("RETRY_WAIT") == 2
    assert all(e["error_class"] == "TRANSIENT" for e in done["events"] if e["to_state"] == "RETRY_WAIT")

    done = wait_state(user, exhausted, TERMINAL)
    assert done["state"] == "FAILED" and done["attempt_count"] == 3 and done["error_class"] == "TRANSIENT"
    assert "attempts exhausted" in done["events"][-1]["reason"]

    log = worker.log_text()
    assert "worker starting" in log and "graceful shutdown is not supported" in log
    password = settings.database_url.get_secret_value().split("@")[0].rsplit(":", 1)[-1]
    assert password not in log


def test_cancel_running_job_and_lexical_scan(
    login: Callable[[str], LoggedIn], start_worker: Callable[[str], WorkerProcess]
) -> None:
    start_worker("e2e-worker-2")
    user = login("analyst")
    slow = submit(user, "/api/v1/jobs/demo", {"message": "slow", "sleep_seconds": 25})
    wait_state(user, slow, {"RUNNING"})
    cancel = user.post(f"/api/v1/jobs/{slow}/cancel")
    assert cancel.status_code == 200 and cancel.json()["state"] == "CANCELLING"
    done = wait_state(user, slow, TERMINAL, timeout=15)
    assert done["state"] == "CANCELLED"
    assert done["events"][-1]["reason"] == "cancellation acknowledged by task"

    source = "pragma solidity ^0.8.0;\ncontract A { function f() public { require(tx.origin == msg.sender); } }\n"
    scan = submit(user, "/api/v1/jobs/lexical-scan", {"filename": "A.sol", "source": source})
    done = wait_state(user, scan, TERMINAL)
    assert done["state"] == "SUCCEEDED"
    output = done["result"]["output"]
    assert output["kind"] == "lexical_observations_not_findings"
    assert [o["rule"] for o in output["observations"]] == ["floating-pragma", "tx-origin"]


def test_killed_worker_job_is_recovered(
    login: Callable[[str], LoggedIn],
    start_worker: Callable[[str], WorkerProcess],
    settings: Settings,
    factory: sessionmaker[Session],
    queue_app: Any,
) -> None:
    """Windows has no graceful worker shutdown (KL-034): a hard stop leaves the job RUNNING until recovery."""
    first = start_worker("doomed-worker")
    user = login("analyst")
    job_id = submit(user, "/api/v1/jobs/demo", {"message": "survive a crash", "sleep_seconds": 3})
    wait_state(user, job_id, {"RUNNING"})
    first.kill()
    time.sleep(1)
    assert get_job(user, job_id)["state"] == "RUNNING"  # nobody noticed yet

    time.sleep(settings.job_stall_timeout_seconds + 1)
    with transaction(factory) as session:
        report = recover(session, settings=settings, queue_app=queue_app)
    assert job_id in report.requeued
    start_worker("rescue-worker")
    done = wait_state(user, job_id, TERMINAL)
    assert done["state"] == "SUCCEEDED" and done["attempt_count"] == 2
    states = [e["to_state"] for e in done["events"]]
    assert states == ["PENDING", "QUEUED", "RUNNING", "STALLED", "QUEUED", "RUNNING", "SUCCEEDED"]
    with factory() as session:
        stale = session.execute(
            text("SELECT count(*) FROM procrastinate_jobs WHERE status = 'doing' AND args->>'job_id' = :j"),
            {"j": job_id},
        ).scalar_one()
    assert stale == 0


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


def test_api_server_starts_with_documented_command(settings: Settings) -> None:
    """`python -m sentinel.api` starts uvicorn on 127.0.0.1 and serves health and readiness."""
    port = _free_port()
    env = worker_env(settings) | {"SENTINEL_API_PORT": str(port)}
    process = subprocess.Popen(
        [PYTHON, "-m", "sentinel.api"], cwd=BACKEND_ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    try:
        base = f"http://127.0.0.1:{port}"

        def healthy() -> bool:
            try:
                return httpx.get(f"{base}/healthz", timeout=1).status_code == 200
            except httpx.HTTPError:
                return False

        wait_for(healthy, timeout=30)
        ready = httpx.get(f"{base}/readyz", timeout=10)
        assert ready.status_code == 200 and ready.json()["status"] == "ready"
        assert "server" not in ready.headers
    finally:
        process.kill()
        output = process.communicate(timeout=30)[0].decode("utf-8", "replace")
    password = settings.database_url.get_secret_value().split("@")[0].rsplit(":", 1)[-1]
    assert password not in output
