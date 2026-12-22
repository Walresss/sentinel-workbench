"""The whole way through the application as an operator walks it: ``python -m sentinel.api`` and
``python -m sentinel.worker`` as separate processes, two people over HTTP, an owned demonstration contract, the real
built-in analyzer. What this machine cannot do (compile and run a test in isolation) must end as BLOCKED."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import socket
import subprocess
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from sentinel.audit import service as audit
from sentinel.core.config import BACKEND_ROOT, REPO_ROOT, Settings
from sentinel.db.session import transaction

from . import test_findings_integration as findings
from .conftest import PYTHON, TEST_PASSWORD, WorkerProcess, wait_for, worker_env
from .test_unit_programs_reports import asset, claim, content, policy

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("ready")]
ready = findings.ready  # chains and providers are in the database
WALLET = REPO_ROOT / "fixtures" / "validation" / "wallet" / "Vulnerable.sol"
DONE = {"SUCCEEDED", "FAILED", "TIMED_OUT", "CANCELLED", "BLOCKED"}
API = "/api/v1"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Server:
    """The API as its own process."""

    def __init__(self, env: dict[str, str], log: Path) -> None:
        port = free_port()
        self.base, self.log = f"http://127.0.0.1:{port}", log
        with log.open("wb") as handle:
            self.process = subprocess.Popen(
                [PYTHON, "-m", "sentinel.api"], cwd=BACKEND_ROOT, stdout=handle, stderr=subprocess.STDOUT,
                env=env | {"SENTINEL_API_PORT": str(port)},
            )  # fmt: skip
        wait_for(lambda: self.status("/healthz") == 200, timeout=40)

    def status(self, path: str) -> int | None:
        try:
            return httpx.get(self.base + path, timeout=15).status_code
        except httpx.HTTPError:
            return None

    def stop(self) -> str:
        self.process.kill()
        self.process.wait(timeout=30)
        return self.log.read_text(encoding="utf-8", errors="replace")


class Person:
    """A signed-in user with an own connection and an own cookie."""

    def __init__(self, base: str, username: str) -> None:
        self.http = httpx.Client(base_url=base, timeout=30, headers={"Accept": "application/json"})
        self.name = username
        answer = self.http.post(f"{API}/auth/login", json={"username": username, "password": TEST_PASSWORD})
        assert answer.status_code == 200, answer.text
        self.http.headers["X-CSRF-Token"] = answer.json()["csrf_token"]

    def get(self, path: str, **params: Any) -> Any:
        answer = self.http.get(API + path, params=params)
        assert answer.status_code == 200, answer.text
        return answer.json()

    def post(self, path: str, body: dict[str, Any] | None = None, expect: int = 201) -> Any:
        answer = self.http.post(API + path, json=body)
        assert answer.status_code == expect, answer.text
        return answer.json()

    def finished(self, job_id: str) -> dict[str, Any]:
        def ended() -> Any:
            job = self.get(f"/jobs/{job_id}")
            time.sleep(0.5)  # the request limit is the real one
            return job["state"] in DONE and job

        return dict(wait_for(ended, timeout=60))


@pytest.fixture
def server(settings: Settings, tmp_path: Path, request: pytest.FixtureRequest) -> Iterator[Server]:
    """With the request limit of the defaults, unless the test names another one."""
    running = Server(worker_env(settings) | getattr(request, "param", {}), tmp_path / "api.log")
    yield running
    running.stop()


def walk(analyst: Person, lead: Person) -> dict[str, str]:
    """From an empty form to an exported draft. Returns the pages that show what was made, with a text on each."""
    # 1. an owned demonstration protocol and contract; the address belongs to nobody
    slug, evidence = f"owned-demo-{uuid.uuid4().hex[:8]}", "https://example.org/project-sentinel/owned-demo"
    protocol = analyst.post("/protocols", {"name": "Owned demo", "slug": slug, "evidence_url": evidence})
    address = "0x" + uuid.uuid4().hex + "00000000"
    contract = analyst.post("/contracts", {"chain_id": 11155111, "address": address})["id"]
    link = {"contract_id": contract, "evidence_url": evidence, "role": "wallet"}
    assert analyst.post(f"/protocols/{protocol['id']}/contracts", link)["protocol_slug"] == slug

    # 2. its source, from the fixtures of this repository
    source = WALLET.read_text(encoding="utf-8")
    snapshot = analyst.post(f"/contracts/{contract}/sources", {
        "files": [{"path": "src/Wallet.sol", "content": source}], "compiler_version": "0.8.30",
        "attestation": "written for this repository, MIT",
    })["snapshot"]["id"]  # fmt: skip

    # 3. analysis by a real program run in the worker; asking twice does not run it twice
    runs = wait_for(lambda: analyst.get(f"/snapshots/{snapshot}/tool-runs"), timeout=60)
    again = analyst.post(f"/snapshots/{snapshot}/analyses", {"engine": "sentinel-lexical"})
    job = analyst.finished(again["job"]["id"])
    assert job["state"] == "SUCCEEDED"
    runs = analyst.get(f"/snapshots/{snapshot}/tool-runs")
    assert [(r["tool"], r["status"]) for r in runs] == [("sentinel-lexical", "COMPLETED")]
    raw = analyst.http.get(f"{API}/tool-runs/{runs[0]['id']}/raw")
    assert raw.status_code == 200 and "tx-origin" in raw.text
    slither = analyst.post(f"/snapshots/{snapshot}/analyses", {"engine": "slither"})["unavailable_run"]
    assert slither["status"] == "TOOL_UNAVAILABLE"  # never a clean result

    # 4. findings with their way back to the run, the file and the line
    found = wait_for(lambda: analyst.get("/findings", contract_id=contract)["items"], timeout=60)
    details = [analyst.get(f"/findings/{f['finding']['id']}") for f in found]
    detail = next(d for d in details if d["finding"]["rule_id"] == "tx-origin")
    finding = detail["finding"]
    line = source.splitlines()[finding["line_start"] - 1]
    assert "tx.origin == owner" in line and finding["excerpt"].strip() == line.strip()
    assert (finding["validation_state"], finding["severity"]) == ("NOT_VALIDATED", "unrated")
    assert [s["run"]["id"] for s in detail["sources"]] == [runs[0]["id"]]

    # 5. triage by a person
    def move(to: str, revision: int, expect: int = 200) -> Any:
        body = {"to": to, "expected_revision": revision, "reason": "read in the source of the demonstration"}
        return analyst.post(f"/findings/{finding['id']}/transitions", body, expect)

    state = move("needs_review", finding["revision"])
    state = move("needs_validation", state["revision"])
    assert state["status"] == "needs_validation"
    move("report_ready", state["revision"], expect=409)  # nothing has shown it

    # 6. nothing may be tested or reported before two people agreed on the rules of a programme
    test_file = (WALLET.parent / "Claim.t.sol").read_text(encoding="utf-8")
    target = {
        "kind": "target", "finding_id": finding["id"], "statement": "a lured owner loses the balance",
        "preconditions": ["the wallet is funded"], "test_source": test_file.replace("../src/", "target/src/"),
    }  # fmt: skip
    early = analyst.post("/validation-runs", target)
    assert (early["result"], early["scope_result"]) == ("BLOCKED", "UNKNOWN"), early["result_reason"]
    program = analyst.post("/programs", {
        "slug": slug, "name": "Owned demo programme", "operator": "Project Sentinel", "platform": "self_hosted",
    })["id"]  # fmt: skip
    rules = policy(assets=[asset(chain_id=11155111, address=address)])
    version = analyst.post(f"/programs/{program}/policies", rules)["policy"]["id"]
    decision = {"decision": "approved", "reason": "rules of our own demonstration"}
    analyst.post(f"/program-policies/{version}/decision", decision, expect=403)
    at = {"type": "source", "path": "src/Wallet.sol", "quote": "tx.origin == owner"}
    at |= {"line_start": finding["line_start"], "line_end": finding["line_start"]}
    shown_by_source = claim() | {"references": [at]}
    guess = claim("An owner could be lured into calling a hostile contract.", "assumption")
    text_of_report = content(summary=[shown_by_source], root_cause=[shown_by_source], impact=[guess])
    draft = {"program_id": program, "finding_id": finding["id"], "content": text_of_report}
    analyst.post("/reports", draft, expect=403)
    lead.post(f"/program-policies/{version}/decision", decision, expect=200)
    assert analyst.get(f"/contracts/{contract}/scope")["result"] == "IN_SCOPE"

    # 7. local validation: permitted now, but this machine has no isolated tier
    run = analyst.post("/validation-runs", target)
    assert (run["result"], run["scope_result"]) == ("BLOCKED", "IN_SCOPE")
    assert "SANDBOX_UNAVAILABLE" in run["result_reason"] and run["broadcast"] is False
    fixture = analyst.post("/validation-runs", {"kind": "fixture", "fixture_id": "tx-origin-vulnerable"})
    assert (fixture["result"], fixture["started_at"]) == ("BLOCKED", None)
    assert analyst.get(f"/findings/{finding['id']}")["finding"]["validation_state"] == "NOT_VALIDATED"

    # 8. a draft that says what is missing; nobody can put it forward, everybody can export it as a draft
    report = analyst.post("/reports", draft)
    problems = {p["code"] for p in report["revisions"][0]["problems"]}
    assert "NOT_REPRODUCED" in problems and report["document"]["confirmed_by_local_test"] is False
    report_id = report["report"]["id"]
    refused = analyst.post(f"/reports/{report_id}/review", {"expected_revision": 1}, expect=409)
    assert "NOT_REPRODUCED" in refused["detail"]
    for fmt in ("markdown", "json"):
        made = analyst.post(f"/reports/{report_id}/exports", {"format": fmt})
        exported = analyst.http.get(f"{API}/report-exports/{made['id']}").text
        assert "tx.origin" in exported and "BLOCKED" in exported and "draft" in exported.lower()

    return {
        f"/contracts/{contract}": address[:10],
        f"/contracts/{contract}/snapshots/{snapshot}": "contract Wallet",
        f"/protocols/{protocol['id']}": "Owned demo",
        f"/analysis-runs/{runs[0]['id']}": "sentinel-lexical",
        f"/findings/{finding['id']}": "tx.origin == owner",
        f"/validation-runs/{run['id']}": "SANDBOX_UNAVAILABLE",
        f"/programs/{program}": "Owned demo programme",
        f"/reports/{report_id}": "Owner check relies on tx.origin",
        f"/jobs/{job['id']}": "",
    }


def test_the_operator_workflow(
    server: Server,
    start_worker: Callable[[str], WorkerProcess],
    make_user: Callable[[str], str],
    factory: sessionmaker[Session],
    settings: Settings,
) -> None:
    worker = start_worker("workflow")
    analyst, lead = Person(server.base, make_user("analyst")), Person(server.base, make_user("lead"))
    walk(analyst, lead)

    # every number of the overview is the number in the database
    shown = analyst.get("/overview")
    queries = {
        "findings_by_status": "SELECT status, count(*) FROM finding GROUP BY 1",
        "findings_by_severity": "SELECT severity, count(*) FROM finding GROUP BY 1",
        "findings_by_validation": "SELECT validation_state, count(*) FROM finding GROUP BY 1",
        "jobs_by_state": "SELECT state, count(*) FROM job GROUP BY 1",
        "reports_by_status": "SELECT status, count(*) FROM report_draft GROUP BY 1",
        "validation_by_result": "SELECT coalesce(result, 'PENDING'), count(*) FROM validation_run GROUP BY 1",
    }
    with factory() as session:
        for name, query in queries.items():
            stored = {str(key): count for key, count in session.execute(text(query))}
            assert {k: v for k, v in shown[name].items() if v} == stored, name
        for name, query in (
            ("contracts", "SELECT count(*) FROM contract"),
            ("protocols", "SELECT count(*) FROM protocol"),
            ("programs", "SELECT count(*) FROM bounty_program"),
        ):
            assert shown["totals"][name] == session.execute(text(query)).scalar_one(), name
    assert shown["workers"] >= 1

    # who did what is on record and unbroken, and neither process wrote a password
    with transaction(factory) as session:
        assert audit.verify_chain(session).ok
        by_lead = session.execute(
            text("SELECT count(*) FROM audit_event e JOIN app_user u ON u.id = e.actor_id WHERE u.username = :n"),
            {"n": lead.name},
        ).scalar_one()
        assert by_lead >= 1
    logs = server.stop() + worker.log_text()
    secret = settings.database_url.get_secret_value().split("@")[0].rsplit(":", 1)[-1]
    assert secret not in logs and TEST_PASSWORD not in logs and "Traceback" not in logs


FRONTEND = REPO_ROOT / "frontend"
EDGE = Path(os.environ.get("PROGRAMFILES(X86)", "C:/")) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
LISTS = (
    "/", "/limits", "/jobs", "/small-projects", "/chains", "/chains/1", "/protocols", "/contracts", "/research",
    "/campaigns", "/analysis-runs", "/findings", "/validation-runs", "/programs", "/reports", "/admin/providers",
    "/admin/compliance", "/admin/audit", "/admin/users",
)  # fmt: skip


needs_browser = pytest.mark.skipif(
    not (EDGE.is_file() and (FRONTEND / "dist/index.html").is_file() and shutil.which("node")
         and (FRONTEND / "node_modules/playwright-core").is_dir()),
    reason="needs Microsoft Edge, Node.js, `npm ci` and `npm run build`",
)  # fmt: skip


@needs_browser
@pytest.mark.parametrize("server", [{"SENTINEL_RATE_LIMIT_PER_MINUTE": "10000"}], indirect=True, ids=["edge"])
def test_the_built_interface_in_a_real_browser(
    server: Server, start_worker: Callable[[str], WorkerProcess], make_user: Callable[[str], str]
) -> None:
    """Every page, light, dark and narrow: no script error, no failed or foreign request, no axe finding (contrast
    included), no sideways scrolling, and the real data is on it."""
    start_worker("browser")
    made = walk(Person(server.base, make_user("analyst")), Person(server.base, make_user("lead")))
    order = {
        "base": server.base, "username": make_user("admin"), "password": TEST_PASSWORD,
        "pages": [{"path": path, "text": shown} for path, shown in (dict.fromkeys(LISTS, "") | made).items()],
    }  # fmt: skip
    check_pages(order)


def check_pages(order: dict[str, Any]) -> None:
    done = subprocess.run(
        ["node", "scripts/browser-check.mjs"], cwd=FRONTEND, input=json.dumps(order), capture_output=True,
        encoding="utf-8", timeout=240, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr[-2000:]
    report = json.loads(done.stdout)
    print(f"Edge {report['version']}, script of a virus scanner added to the pages: {report['scanner']}")
    visits = report["visits"]
    assert len(visits) == 3 * (1 + len(order["pages"]))
    wrong = {f"{v['path']} {v['scheme']} {v['width']}": v["problems"] for v in visits if v["problems"]}
    assert not wrong, json.dumps(wrong, indent=1, ensure_ascii=False)
    assert all(v["heading"] for v in visits)


# --- the database goes away ----------------------------------------------------------------------------------------


class Line:
    """A TCP line to the real database that can be cut and mended."""

    def __init__(self, host: str, port: int) -> None:
        self._target, self._open = (host, port), True
        self._pairs: list[socket.socket] = []
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = int(self._listener.getsockname()[1])
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                near, _ = self._listener.accept()
            except OSError:
                return
            if not self._open:
                near.close()
                continue
            far = socket.create_connection(self._target)
            self._pairs += [near, far]
            for a, b in ((near, far), (far, near)):
                threading.Thread(target=self._copy, args=(a, b), daemon=True).start()

    @staticmethod
    def _copy(source: socket.socket, sink: socket.socket) -> None:
        try:
            while data := source.recv(65536):
                sink.sendall(data)
        except OSError:
            pass
        for end in (source, sink):
            end.close()

    def cut(self) -> None:
        self._open = False
        for end in self._pairs:
            with contextlib.suppress(OSError):
                end.shutdown(socket.SHUT_RDWR)
        self._pairs.clear()

    def mend(self) -> None:
        self._open = True

    def close(self) -> None:
        self.cut()
        self._listener.close()


def test_the_api_survives_a_lost_database(settings: Settings, make_user: Callable[[str], str], tmp_path: Path) -> None:
    env = worker_env(settings)
    head, _, tail = env["SENTINEL_DATABASE_URL"].partition("@")
    host, _, name = tail.partition("/")
    line = Line(host.split(":")[0], int(host.split(":")[1]))
    env["SENTINEL_DATABASE_URL"] = f"{head}@127.0.0.1:{line.port}/{name}"
    server = Server(env, tmp_path / "api.log")
    try:
        viewer = Person(server.base, make_user("viewer"))
        assert viewer.get("/overview")
        line.cut()
        answer = viewer.http.get(f"{API}/overview")
        assert answer.status_code == 503, answer.text
        body = answer.json()
        assert body["error_class"] == "TRANSIENT" and answer.headers["Retry-After"] == "5"
        assert "sentinel_test" not in answer.text and "127.0.0.1" not in answer.text
        assert server.status("/healthz") == 200 and server.status("/readyz") == 503
        line.mend()
        wait_for(lambda: server.status("/readyz") == 200, timeout=30)
        assert viewer.get("/overview")  # the session is still valid
    finally:
        log = server.stop()
        line.close()
    secret = head.rsplit(":", 1)[-1]
    assert secret not in log and "database not available" in log


def test_the_worker_returns_after_a_lost_database(
    settings: Settings, factory: sessionmaker[Session], make_user: Callable[[str], str], tmp_path: Path, server: Server
) -> None:
    env = worker_env(settings)
    head, _, tail = env["SENTINEL_DATABASE_URL"].partition("@")
    host, _, name = tail.partition("/")
    line = Line(host.split(":")[0], int(host.split(":")[1]))
    env["SENTINEL_DATABASE_URL"] = f"{head}@127.0.0.1:{line.port}/{name}"
    log = tmp_path / "worker.log"
    with log.open("wb") as handle:
        process = subprocess.Popen(
            [PYTHON, "-m", "sentinel.worker", "--name", "cut-off"], cwd=BACKEND_ROOT, env=env, stdout=handle,
            stderr=subprocess.STDOUT,
        )  # fmt: skip
    try:
        user = Person(server.base, make_user("analyst"))
        first = user.post("/jobs/demo", {"message": "before"})["id"]
        assert user.finished(first)["state"] == "SUCCEEDED"
        line.cut()
        time.sleep(3)
        second = user.post("/jobs/demo", {"message": "during"})["id"]
        time.sleep(2)
        assert user.get(f"/jobs/{second}")["state"] == "QUEUED"  # kept, not lost
        line.mend()
        assert user.finished(second)["state"] == "SUCCEEDED"
    finally:
        process.kill()
        process.wait(timeout=30)
        line.close()
    assert head.rsplit(":", 1)[-1] not in log.read_text(encoding="utf-8", errors="replace")
