"""Readiness: probe each dependency and report its actual status. Never raises; failures become checks."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field

from sqlalchemy.orm import Session, sessionmaker

from sentinel.compliance.registry import Registry
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.db.repositories import ComplianceRepository, SystemRepository
from sentinel.sandbox import SandboxRunner

logger = logging.getLogger("sentinel.readiness")
WORKER_HEARTBEAT_WINDOW_S = 60


@dataclass(frozen=True)
class Check:
    ok: bool
    required: bool
    detail: str


@dataclass(frozen=True)
class ReadinessReport:
    checks: dict[str, Check] = field(default_factory=dict)

    @property
    def ready(self) -> bool:
        return all(c.ok for c in self.checks.values() if c.required)


class ReadinessService:
    def __init__(
        self,
        *,
        factory: sessionmaker[Session],
        registry: Registry,
        alembic_heads: frozenset[str],
        artifacts: FilesystemArtifactStore,
        sandbox: SandboxRunner,
        registry_sync_error: str | None = None,
    ) -> None:
        self._factory = factory
        self._registry = registry
        self._heads = alembic_heads
        self._artifacts = artifacts
        self._sandbox = sandbox
        self._sync_error = registry_sync_error

    def check(self) -> ReadinessReport:
        checks: dict[str, Check] = {}

        def run(name: str, required: bool, probe: Callable[[], tuple[bool, str]]) -> None:
            try:
                ok, detail = probe()
            except Exception as exc:  # noqa: BLE001 - readiness must report, never raise
                ok, detail = False, type(exc).__name__
                logger.warning("readiness check failed", extra={"check": name, "error": type(exc).__name__})
            checks[name] = Check(ok, required, detail)

        with self._factory() as session:
            system, compliance = SystemRepository(session), ComplianceRepository(session)
            probes: list[tuple[str, bool, Callable[[], tuple[bool, str]]]] = [
                ("database", True, lambda: (True, f"PostgreSQL {system.server_version()}")),
                ("migrations", True, lambda: self._migrations(system)),
                ("queue_schema", True, lambda: self._queue_schema(system)),
                ("compliance_registry", True, lambda: self._registry_check(compliance)),
                ("workers", False, lambda: self._workers(system)),
            ]
            for name, required, probe in probes:
                run(name, required, probe)
                session.rollback()  # each probe in a fresh transaction; a failed one must not poison the next

        def artifacts() -> tuple[bool, str]:
            self._artifacts.check_writable()
            return True, "artifact root writable"

        run("artifact_store", True, artifacts)
        sandbox = self._sandbox.runtime_status()
        checks["isolated_execution"] = Check(sandbox.available, False, sandbox.reason)
        return ReadinessReport(checks)

    def _migrations(self, system: SystemRepository) -> tuple[bool, str]:
        current = system.migration_revisions()
        return current == set(self._heads), f"database at {sorted(current)}, code head {sorted(self._heads)}"

    @staticmethod
    def _queue_schema(system: SystemRepository) -> tuple[bool, str]:
        present = system.queue_schema_present()
        return present, "procrastinate schema present" if present else "procrastinate schema missing"

    def _registry_check(self, compliance: ComplianceRepository) -> tuple[bool, str]:
        count = compliance.count()
        ok = self._registry.revision in compliance.revisions() and count >= len(self._registry.components)
        detail = f"file revision {self._registry.revision}; {count} components in database"
        if self._sync_error:
            detail += f"; last sync error: {self._sync_error}"
        return ok, detail

    @staticmethod
    def _workers(system: SystemRepository) -> tuple[bool, str]:
        seen = system.live_worker_count(WORKER_HEARTBEAT_WINDOW_S)
        return seen > 0, f"{seen} worker(s) with a heartbeat in the last {WORKER_HEARTBEAT_WINDOW_S} s"
