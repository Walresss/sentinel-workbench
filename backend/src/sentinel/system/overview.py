"""Counts for the start page. Every number is a query over stored rows at the time of the request.

There is no cache, no estimate and no default: a table without rows is reported as zero, and a group without rows is
absent. ``workers`` counts worker processes with a recent heartbeat, nothing else.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from sentinel.db.repositories import OverviewRepository, SystemRepository
from sentinel.scope.programs import ProgramService
from sentinel.system.readiness import WORKER_HEARTBEAT_WINDOW_S


@dataclass(frozen=True)
class Overview:
    generated_at: datetime
    workers: int
    worker_window_seconds: int
    totals: dict[str, int]
    jobs_by_state: dict[str, int]
    findings_by_status: dict[str, int]
    findings_by_severity: dict[str, int]
    findings_by_validation: dict[str, int]
    contracts_by_source: dict[str, int]
    tool_runs: list[tuple[str, str, int]]  # tool, status, runs
    validation_by_result: dict[str, int]
    reports_by_status: dict[str, int]
    campaigns_by_status: dict[str, int]
    programs_by_attention: dict[str, int]
    latest: dict[str, datetime | None]


class OverviewService:
    def __init__(self, session: Session) -> None:
        self._s = session

    def read(self) -> Overview:
        repo = OverviewRepository(self._s)
        attention: dict[str, int] = {}
        for item in ProgramService(self._s).programs():
            for code in item.state().attention:
                attention[code] = attention.get(code, 0) + 1
        by_status, by_severity, by_validation = repo.findings_by()
        return Overview(
            generated_at=datetime.now(UTC),
            workers=SystemRepository(self._s).live_worker_count(WORKER_HEARTBEAT_WINDOW_S),
            worker_window_seconds=WORKER_HEARTBEAT_WINDOW_S,
            totals=repo.totals(),
            jobs_by_state=repo.jobs_by_state(),
            findings_by_status=by_status,
            findings_by_severity=by_severity,
            findings_by_validation=by_validation,
            contracts_by_source=repo.contracts_by_source(),
            tool_runs=repo.tool_runs(),
            validation_by_result=repo.validation_by_result(),
            reports_by_status=repo.reports_by_status(),
            campaigns_by_status=repo.campaigns_by_status(),
            programs_by_attention=attention,
            latest=repo.latest(),
        )
