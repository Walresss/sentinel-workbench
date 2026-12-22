"""Repositories: the only place that builds SQL.

One class per aggregate (users/sessions, jobs/events, compliance, audit, artifacts; chains, providers,
discovery, indexer cursors, campaigns; contracts and source snapshots; tool runs;
findings and AI proposals; validation; programme rules, scope and
reports) plus ``SystemRepository`` for
infrastructure probes. Repositories return ORM objects or plain values, never decide business rules, never commit
(the caller owns the transaction) and never touch HTTP concerns.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import Boolean, Select, and_, case, func, literal_column, or_, select, text, update
from sqlalchemy.dialects.postgresql import aggregate_order_by, insert
from sqlalchemy.orm import Session

from sentinel.core.evidence import evidence_class_for
from sentinel.core.ids import uuid7
from sentinel.db.models import (
    VALIDATION_CONCLUSIVE,
    AiOutput,
    AiRun,
    Approval,
    AppUser,
    Artifact,
    AuditEvent,
    BountyProgram,
    Campaign,
    Chain,
    ComplianceComponent,
    ComplianceReview,
    Contract,
    ContractEvidence,
    ContractRelation,
    DiscoveryObservation,
    Finding,
    FindingAnnotation,
    FindingChange,
    FindingLink,
    FindingSource,
    IndexerCursor,
    Job,
    JobEvent,
    KnownIssueMatch,
    PolicyCheck,
    ProgramAsset,
    ProgramPolicy,
    Protocol,
    ProtocolContract,
    ProviderConfig,
    ProviderQuotaUsage,
    RawResponse,
    ReportDraft,
    ReportExport,
    ReportRevision,
    ReportSubmission,
    ScopeDecision,
    SourceAcquisition,
    SourceFile,
    SourceSnapshot,
    ToolFinding,
    ToolRun,
    UserSession,
    ValidationRun,
)


@dataclass(frozen=True)
class Page[T]:
    items: list[T]
    next_cursor: str | None


def _page[T](rows: Sequence[T], limit: int, cursor_of: Any) -> Page[T]:
    more = len(rows) > limit
    items = list(rows[:limit])
    return Page(items, str(cursor_of(items[-1])) if more and items else None)


class UserRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def get(self, user_id: uuid.UUID) -> AppUser | None:
        return self._s.get(AppUser, user_id)

    def get_by_username_for_update(self, username: str) -> AppUser | None:
        return self._s.execute(
            select(AppUser).where(AppUser.username == username).with_for_update()
        ).scalar_one_or_none()

    def username_exists(self, username: str) -> bool:
        return self._s.execute(select(AppUser.id).where(AppUser.username == username)).first() is not None

    def list_all(self) -> list[AppUser]:
        return list(self._s.execute(select(AppUser).order_by(AppUser.username)).scalars())

    def add(self, user: AppUser) -> AppUser:
        self._s.add(user)
        self._s.flush()
        return user

    def add_session(self, user_session: UserSession) -> None:
        self._s.add(user_session)

    def find_valid_session(self, token_hash: bytes, now: datetime) -> tuple[UserSession, AppUser] | None:
        row = self._s.execute(
            select(UserSession, AppUser)
            .join(AppUser, AppUser.id == UserSession.user_id)
            .where(
                UserSession.token_hash == token_hash,
                UserSession.revoked_at.is_(None),
                UserSession.idle_expires_at > now,
                UserSession.absolute_expires_at > now,
                AppUser.is_active.is_(True),
            )
        ).one_or_none()
        return (row[0], row[1]) if row is not None else None

    def revoke_session(self, session_id: uuid.UUID) -> None:
        self._s.execute(update(UserSession).where(UserSession.id == session_id).values(revoked_at=func.now()))

    def revoke_sessions_of(self, user_id: uuid.UUID) -> None:
        self._s.execute(
            update(UserSession)
            .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
            .values(revoked_at=func.now())
        )


class JobRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def get(self, job_id: uuid.UUID) -> Job | None:
        return self._s.get(Job, job_id)

    def get_for_update(self, job_id: uuid.UUID) -> Job | None:
        return self._s.execute(select(Job).where(Job.id == job_id).with_for_update()).scalar_one_or_none()

    def get_by_key(self, job_type: str, idempotency_key: str) -> Job | None:
        return self._s.execute(
            select(Job).where(Job.job_type == job_type, Job.idempotency_key == idempotency_key)
        ).scalar_one_or_none()

    def states_about(self, job_type: str, field: str, value: str) -> list[str]:
        """States of all jobs of one type whose input names this object."""
        stmt = select(Job.state).where(Job.job_type == job_type, Job.input[field].astext == value)
        return list(self._s.execute(stmt).scalars())

    def insert_if_absent(self, values: dict[str, Any]) -> uuid.UUID | None:
        """Insert unless (job_type, idempotency_key) exists; returns the new id or None."""
        stmt = (
            insert(Job)
            .values(**values)
            .on_conflict_do_nothing(constraint="uq_job_type_idempotency_key")
            .returning(Job.id)
        )
        new_id: uuid.UUID | None = self._s.execute(stmt).scalar()
        return new_id

    def page(self, *, state: str | None, job_type: str | None, limit: int, cursor: uuid.UUID | None) -> Page[Job]:
        stmt = select(Job).order_by(Job.id.desc()).limit(limit + 1)  # UUIDv7 ids are time-ordered
        if state:
            stmt = stmt.where(Job.state == state)
        if job_type:
            stmt = stmt.where(Job.job_type == job_type)
        if cursor:
            stmt = stmt.where(Job.id < cursor)
        return _page(self._s.execute(stmt).scalars().all(), limit, lambda j: j.id)

    def events(self, job_id: uuid.UUID) -> list[JobEvent]:
        return list(self._s.execute(select(JobEvent).where(JobEvent.job_id == job_id).order_by(JobEvent.id)).scalars())

    def add_event(self, event: JobEvent) -> None:
        self._s.add(event)

    def state_of(self, job_id: uuid.UUID) -> str | None:
        state: str | None = self._s.execute(select(Job.state).where(Job.id == job_id)).scalar_one_or_none()
        return state

    def touch_heartbeat(
        self, job_id: uuid.UUID, procrastinate_job_id: int, states: Sequence[str], now: datetime
    ) -> None:
        self._s.execute(
            update(Job)
            .where(Job.id == job_id, Job.procrastinate_job_id == procrastinate_job_id, Job.state.in_(states))
            .values(heartbeat_at=now)
        )

    def lock_stale(self, states: Sequence[str], heartbeat_before: datetime) -> list[Job]:
        return list(
            self._s.execute(
                select(Job)
                .where(Job.state.in_(states), or_(Job.heartbeat_at.is_(None), Job.heartbeat_at < heartbeat_before))
                .with_for_update(skip_locked=True)
            ).scalars()
        )

    def lock_created_before(self, state: str, created_before: datetime) -> list[Job]:
        return list(
            self._s.execute(
                select(Job).where(Job.state == state, Job.created_at < created_before).with_for_update(skip_locked=True)
            ).scalars()
        )


class ComplianceRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def get(self, component_id: str) -> ComplianceComponent | None:
        return self._s.get(ComplianceComponent, component_id)

    def search(self, *, status: str | None = None, kind: str | None = None) -> list[ComplianceComponent]:
        stmt = select(ComplianceComponent).order_by(ComplianceComponent.id)
        if status:
            stmt = stmt.where(ComplianceComponent.commercial_status == status)
        if kind:
            stmt = stmt.where(ComplianceComponent.kind == kind)
        return list(self._s.execute(stmt).scalars())

    def ids(self) -> set[str]:
        return set(self._s.execute(select(ComplianceComponent.id)).scalars())

    def upsert(self, values: dict[str, Any]) -> None:
        stmt = insert(ComplianceComponent).values(**values)
        self._s.execute(stmt.on_conflict_do_update(index_elements=[ComplianceComponent.id], set_=values))

    def revisions(self) -> set[str]:
        return set(self._s.execute(select(ComplianceComponent.registry_revision).distinct()).scalars())

    def count(self) -> int:
        count: int = self._s.execute(select(func.count()).select_from(ComplianceComponent)).scalar_one()
        return count

    def reviews(self, component_id: str) -> list[ComplianceReview]:
        return list(
            self._s.execute(
                select(ComplianceReview)
                .where(ComplianceReview.component_id == component_id)
                .order_by(ComplianceReview.created_at)
            ).scalars()
        )

    def active_review_types(self, component_id: str, on: date) -> set[str]:
        return set(
            self._s.execute(
                select(ComplianceReview.review_type).where(
                    ComplianceReview.component_id == component_id,
                    ComplianceReview.valid_from <= on,
                    or_(ComplianceReview.valid_until.is_(None), ComplianceReview.valid_until >= on),
                )
            ).scalars()
        )

    def add_review(self, review: ComplianceReview) -> ComplianceReview:
        self._s.add(review)
        self._s.flush()
        return review


class AuditRepository:
    _CHAIN_LOCK_KEY = 7_265_110_001  # arbitrary constant for pg_advisory_xact_lock

    def __init__(self, session: Session) -> None:
        self._s = session

    def lock_chain(self) -> None:
        """Serialize writers for the rest of the transaction so the hash chain cannot fork."""
        self._s.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": self._CHAIN_LOCK_KEY})

    def holds_chain_lock(self) -> bool:
        """True if this session's transaction already holds the chain lock (it has appended events)."""
        held: bool = self._s.execute(
            text(
                "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid() "
                "AND granted AND objsubid = 1 AND ((classid::bigint << 32) | objid::bigint) = :k)"
            ),
            {"k": self._CHAIN_LOCK_KEY},
        ).scalar_one()
        return held

    def last_hash(self) -> bytes | None:
        last: bytes | None = self._s.execute(
            select(AuditEvent.row_hash).order_by(AuditEvent.id.desc()).limit(1)
        ).scalar()
        return last

    def add(self, event: AuditEvent) -> AuditEvent:
        self._s.add(event)
        self._s.flush()
        return event

    def iterate(self) -> Iterator[AuditEvent]:
        yield from self._s.execute(select(AuditEvent).order_by(AuditEvent.id)).scalars()

    def page(self, *, action: str | None, limit: int, cursor: int | None) -> Page[AuditEvent]:
        stmt = select(AuditEvent).order_by(AuditEvent.id.desc()).limit(limit + 1)
        if action:
            stmt = stmt.where(AuditEvent.action == action)
        if cursor:
            stmt = stmt.where(AuditEvent.id < cursor)
        return _page(self._s.execute(stmt).scalars().all(), limit, lambda e: e.id)


class ArtifactRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def get(self, artifact_id: uuid.UUID) -> Artifact | None:
        return self._s.get(Artifact, artifact_id)

    def insert_or_get(self, values: dict[str, Any]) -> Artifact:
        self._s.execute(insert(Artifact).values(**values).on_conflict_do_nothing(index_elements=[Artifact.sha256]))
        return self._s.execute(select(Artifact).where(Artifact.sha256 == values["sha256"])).scalar_one()


class SystemRepository:
    """Read-only infrastructure probes used by readiness."""

    def __init__(self, session: Session) -> None:
        self._s = session

    def server_version(self) -> str:
        self._s.execute(text("SET LOCAL statement_timeout = 3000"))
        version: str = self._s.execute(text("SHOW server_version")).scalar_one()
        return version

    def user_count(self) -> int:
        count: int = self._s.execute(text("SELECT count(*) FROM app_user")).scalar_one()
        return count

    def migration_revisions(self) -> set[str]:
        """Empty for a database without tables."""
        if not self._s.execute(text("SELECT to_regclass('alembic_version') IS NOT NULL")).scalar_one():
            return set()
        return set(self._s.execute(text("SELECT version_num FROM alembic_version")).scalars())

    def queue_schema_present(self) -> bool:
        return bool(self._s.execute(text("SELECT to_regclass('procrastinate_jobs') IS NOT NULL")).scalar_one())

    def live_worker_count(self, within_seconds: int) -> int:
        count: int = self._s.execute(
            text("SELECT count(*) FROM procrastinate_workers WHERE last_heartbeat > now() - make_interval(secs => :s)"),
            {"s": within_seconds},
        ).scalar_one()
        return count


class OverviewRepository:
    """Plain counts over stored rows."""

    def __init__(self, session: Session) -> None:
        self._s = session

    def _grouped(self, column: Any) -> dict[str, int]:
        rows = self._s.execute(select(column, func.count()).group_by(column).order_by(column)).all()
        return {str(key): int(count) for key, count in rows if key is not None}

    def totals(self) -> dict[str, int]:
        tables: dict[str, Any] = {
            "chains": select(func.count()).select_from(Chain),
            "chains_enabled": select(func.count()).select_from(Chain).where(Chain.enabled.is_(True)),
            "protocols": select(func.count()).select_from(Protocol),
            "contracts": select(func.count()).select_from(Contract),
            "source_snapshots": select(func.count()).select_from(SourceSnapshot),
            "findings": select(func.count()).select_from(Finding),
            "programs": select(func.count()).select_from(BountyProgram),
            "reports": select(func.count()).select_from(ReportDraft),
        }
        row = self._s.execute(select(*[stmt.scalar_subquery().label(name) for name, stmt in tables.items()])).one()
        return {name: int(getattr(row, name)) for name in tables}

    def jobs_by_state(self) -> dict[str, int]:
        return self._grouped(Job.state)

    def findings_by(self) -> tuple[dict[str, int], dict[str, int], dict[str, int]]:
        """By status, severity and validation state, from one pass over the table."""
        columns = (Finding.status, Finding.severity, Finding.validation_state)
        counts: tuple[dict[str, int], ...] = ({}, {}, {})
        for *keys, count in self._s.execute(select(*columns, func.count()).group_by(*columns).order_by(*columns)):
            for group, key in zip(counts, keys, strict=True):
                group[key] = group.get(key, 0) + int(count)
        return counts[0], counts[1], counts[2]

    def contracts_by_source(self) -> dict[str, int]:
        return self._grouped(Contract.verification_status)

    def reports_by_status(self) -> dict[str, int]:
        return self._grouped(ReportDraft.status)

    def campaigns_by_status(self) -> dict[str, int]:
        return self._grouped(Campaign.status)

    def validation_by_result(self) -> dict[str, int]:
        return self._grouped(func.coalesce(ValidationRun.result, "OPEN"))

    def tool_runs(self) -> list[tuple[str, str, int]]:
        stmt = select(ToolRun.tool, ToolRun.status, func.count()).group_by(ToolRun.tool, ToolRun.status)
        rows = self._s.execute(stmt.order_by(ToolRun.tool, ToolRun.status)).all()
        return [(tool, status, int(count)) for tool, status, count in rows]

    def latest(self) -> dict[str, datetime | None]:
        columns: dict[str, Any] = {
            "job_finished": func.max(Job.finished_at),
            "discovery_observation": func.max(DiscoveryObservation.observed_at),
            "contract_evidence": func.max(ContractEvidence.created_at),
            "source_snapshot": func.max(SourceSnapshot.created_at),
            "tool_run": func.max(ToolRun.started_at),
        }
        row = self._s.execute(select(*[select(c).scalar_subquery().label(n) for n, c in columns.items()])).one()
        return {name: getattr(row, name) for name in columns}


# --- Discovery ----------------------------------------------------------------------------------------------------


class ChainRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def get(self, chain_id: int) -> Chain | None:
        return self._s.get(Chain, chain_id)

    def search(self, *, enabled: bool | None = None, testnet: bool | None = None) -> list[Chain]:
        stmt = select(Chain).order_by(Chain.id)
        if enabled is not None:
            stmt = stmt.where(Chain.enabled.is_(enabled))
        if testnet is not None:
            stmt = stmt.where(Chain.is_testnet.is_(testnet))
        return list(self._s.execute(stmt).scalars())

    def upsert_metadata(self, values: dict[str, Any]) -> bool:
        """Insert or refresh metadata; never changes ``enabled`` of an existing row. Returns True when inserted."""
        refresh = {k: v for k, v in values.items() if k not in ("id", "enabled", "created_at")}
        stmt = (
            insert(Chain)
            .values(**values)
            .on_conflict_do_update(index_elements=[Chain.id], set_=refresh)
            .returning(literal_column("xmax = 0", Boolean))
        )
        inserted: bool = bool(self._s.execute(stmt).scalar_one())
        return inserted


class ProviderRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def get(self, provider_id: str) -> ProviderConfig | None:
        return self._s.get(ProviderConfig, provider_id)

    def search(self, *, chain_id: int | None = None) -> list[ProviderConfig]:
        stmt = select(ProviderConfig).order_by(ProviderConfig.priority, ProviderConfig.id)
        if chain_id is not None:
            stmt = stmt.where(ProviderConfig.chain_id == chain_id)
        return list(self._s.execute(stmt).scalars())

    def ids(self) -> set[str]:
        return set(self._s.execute(select(ProviderConfig.id)).scalars())

    def upsert(self, values: dict[str, Any]) -> None:
        stmt = insert(ProviderConfig).values(**values)
        keep = {"id", "last_health_at", "last_health_status", "consecutive_failures", "circuit_open_until"}
        self._s.execute(
            stmt.on_conflict_do_update(
                index_elements=[ProviderConfig.id], set_={k: v for k, v in values.items() if k not in keep}
            )
        )

    def increment_usage(self, provider_id: str, window_start: datetime, calls: int = 1) -> int:
        stmt = (
            insert(ProviderQuotaUsage)
            .values(provider_id=provider_id, window_start=window_start, calls=calls)
            .on_conflict_do_update(
                index_elements=[ProviderQuotaUsage.provider_id, ProviderQuotaUsage.window_start],
                set_={"calls": ProviderQuotaUsage.calls + calls},
            )
            .returning(ProviderQuotaUsage.calls)
        )
        total: int = self._s.execute(stmt).scalar_one()
        return total

    def usage(self, provider_id: str, window_start: datetime) -> int:
        calls: int | None = self._s.execute(
            select(ProviderQuotaUsage.calls).where(
                ProviderQuotaUsage.provider_id == provider_id, ProviderQuotaUsage.window_start == window_start
            )
        ).scalar_one_or_none()
        return calls or 0

    def record_success(self, provider_id: str, now: datetime, status: str) -> None:
        self._s.execute(
            update(ProviderConfig)
            .where(ProviderConfig.id == provider_id)
            .values(consecutive_failures=0, circuit_open_until=None, last_health_at=now, last_health_status=status)
        )

    def record_failure(
        self, provider_id: str, now: datetime, status: str, *, threshold: int, open_for: timedelta
    ) -> int:
        failures = ProviderConfig.consecutive_failures + 1
        stmt = (
            update(ProviderConfig)
            .where(ProviderConfig.id == provider_id)
            .values(
                consecutive_failures=failures,
                circuit_open_until=case(
                    (failures >= threshold, now + open_for), else_=ProviderConfig.circuit_open_until
                ),
                last_health_at=now,
                last_health_status=status,
            )
            .returning(ProviderConfig.consecutive_failures)
        )
        count: int = self._s.execute(stmt).scalar_one()
        return count

    def add_raw_response(self, values: dict[str, Any]) -> uuid.UUID:
        row = RawResponse(**values)
        self._s.add(row)
        self._s.flush()
        return row.id


@dataclass(frozen=True)
class CandidateRow:
    association: ProtocolContract
    contract: Contract
    protocol: Protocol


class DiscoveryRepository:
    """Protocols, contracts, protocol-contract candidates and insert-only observations."""

    def __init__(self, session: Session) -> None:
        self._s = session

    # protocols
    def protocol(self, protocol_id: uuid.UUID) -> Protocol | None:
        return self._s.get(Protocol, protocol_id)

    def protocol_by_slug(self, slug: str) -> Protocol | None:
        return self._s.execute(select(Protocol).where(Protocol.canonical_slug == slug)).scalar_one_or_none()

    def _facts_of(self, scan: str) -> Select[DiscoveryObservation]:
        return select(DiscoveryObservation).where(
            DiscoveryObservation.subject_type == "protocol", DiscoveryObservation.claim["scan"].astext == scan
        )

    def slugs_seen_by(self, scan: str) -> set[str]:
        """Protocols that a search has already looked at."""
        facts = self._facts_of(scan).subquery()
        stmt = select(Protocol.canonical_slug).join(facts, facts.c.protocol_id == Protocol.id)
        return set(self._s.execute(stmt).scalars())

    def seen_by(
        self, scan: str, limit: int
    ) -> list[tuple[Protocol, DiscoveryObservation, list[tuple[ProtocolContract, Contract]]]]:
        """What a search found, newest first: protocol, the fact it stored, and the contracts named for it."""
        facts = list(
            self._s.execute(
                self._facts_of(scan)
                .order_by(DiscoveryObservation.observed_at.desc(), DiscoveryObservation.id)
                .limit(limit)
            ).scalars()
        )
        ids = [f.protocol_id for f in facts]
        protocols = {p.id: p for p in self._s.execute(select(Protocol).where(Protocol.id.in_(ids))).scalars()}
        links: dict[uuid.UUID, list[tuple[ProtocolContract, Contract]]] = {}
        for link, contract in self._s.execute(
            select(ProtocolContract, Contract)
            .join(Contract, Contract.id == ProtocolContract.contract_id)
            .where(ProtocolContract.protocol_id.in_(ids))
            .order_by(ProtocolContract.first_seen_at, ProtocolContract.id)
        ):
            links.setdefault(link.protocol_id, []).append((link, contract))
        return [
            (protocols[f.protocol_id], f, links.get(f.protocol_id, [])) for f in facts if f.protocol_id in protocols
        ]

    def finding_counts(self, contract_ids: list[uuid.UUID]) -> dict[uuid.UUID, int]:
        stmt = (
            select(Finding.contract_id, func.count())
            .where(Finding.contract_id.in_(contract_ids))
            .group_by(Finding.contract_id)
        )
        return {row[0]: row[1] for row in self._s.execute(stmt)}

    def contract_names(self, snapshot_ids: list[uuid.UUID]) -> dict[uuid.UUID | None, str]:
        stmt = select(SourceSnapshot.id, SourceSnapshot.contract_name).where(SourceSnapshot.id.in_(snapshot_ids))
        return {row[0]: row[1] for row in self._s.execute(stmt) if row[1]}

    def contracts_without_source(self, scan: str, limit: int) -> list[Contract]:
        """Contracts of the protocols a search found, for which nobody has been asked for source successfully yet."""
        facts = self._facts_of(scan).subquery()
        stmt = (
            select(Contract)
            .where(
                Contract.latest_snapshot_id.is_(None),
                Contract.verification_status.in_(["NOT_CHECKED", "BLOCKED_BY_POLICY", "PROVIDER_UNAVAILABLE"]),
                Contract.id.in_(
                    select(ProtocolContract.contract_id).join(
                        facts, facts.c.protocol_id == ProtocolContract.protocol_id
                    )
                ),
            )
            .order_by(Contract.id.desc())
            .limit(limit)
        )
        return list(self._s.execute(stmt).scalars())

    def insert_protocol_if_absent(self, values: dict[str, Any]) -> Protocol:
        self._s.execute(insert(Protocol).values(**values).on_conflict_do_nothing(index_elements=["canonical_slug"]))
        found = self.protocol_by_slug(values["canonical_slug"])
        assert found is not None
        return found

    def protocols_page(
        self, *, category: str | None, confidence: str | None, limit: int, cursor: uuid.UUID | None,
        search: str | None = None, chain_id: int | None = None,
    ) -> Page[Protocol]:  # fmt: skip
        stmt = select(Protocol).order_by(Protocol.id.desc()).limit(limit + 1)
        if search:
            stmt = stmt.where(
                or_(
                    Protocol.name.icontains(search, autoescape=True),
                    Protocol.canonical_slug.icontains(search, autoescape=True),
                )
            )
        if chain_id is not None:
            on_chain = select(ProtocolContract.protocol_id).join(Contract, Contract.id == ProtocolContract.contract_id)
            stmt = stmt.where(Protocol.id.in_(on_chain.where(Contract.chain_id == chain_id)))
        if category:
            stmt = stmt.where(Protocol.category == category)
        if confidence:
            stmt = stmt.where(Protocol.confidence == confidence)
        if cursor:
            stmt = stmt.where(Protocol.id < cursor)
        return _page(self._s.execute(stmt).scalars().all(), limit, lambda p: p.id)

    def protocol_chain_ids(self, protocol_id: uuid.UUID) -> list[int]:
        return list(
            self._s.execute(
                select(Contract.chain_id)
                .join(ProtocolContract, ProtocolContract.contract_id == Contract.id)
                .where(ProtocolContract.protocol_id == protocol_id)
                .distinct()
                .order_by(Contract.chain_id)
            ).scalars()
        )

    # contracts
    def contract(self, contract_id: uuid.UUID) -> Contract | None:
        return self._s.get(Contract, contract_id)

    def contract_at(self, chain_id: int, address: bytes) -> Contract | None:
        return self._s.execute(
            select(Contract).where(Contract.chain_id == chain_id, Contract.address == address)
        ).scalar_one_or_none()

    def insert_contract_if_absent(self, chain_id: int, address: bytes) -> Contract:
        self._s.execute(
            insert(Contract)
            .values(id=_new_id(), chain_id=chain_id, address=address)
            .on_conflict_do_nothing(constraint="uq_contract_chain_address")
        )
        found = self.contract_at(chain_id, address)
        assert found is not None
        return found

    def contracts_needing_code_check(self, chain_id: int, limit: int) -> list[Contract]:
        return list(
            self._s.execute(
                select(Contract)
                .where(Contract.chain_id == chain_id, Contract.code_checked_block.is_(None))
                .order_by(Contract.first_seen_at)
                .limit(limit)
            ).scalars()
        )

    # candidates (protocol <-> contract associations)
    def association(self, association_id: uuid.UUID) -> ProtocolContract | None:
        return self._s.get(ProtocolContract, association_id)

    def association_for(self, protocol_id: uuid.UUID, contract_id: uuid.UUID) -> ProtocolContract | None:
        return self._s.execute(
            select(ProtocolContract).where(
                ProtocolContract.protocol_id == protocol_id, ProtocolContract.contract_id == contract_id
            )
        ).scalar_one_or_none()

    def insert_association_if_absent(self, values: dict[str, Any]) -> ProtocolContract:
        self._s.execute(
            insert(ProtocolContract).values(**values).on_conflict_do_nothing(constraint="uq_protocol_contract")
        )
        found = self.association_for(values["protocol_id"], values["contract_id"])
        assert found is not None
        return found

    def associations_of_contract(self, contract_id: uuid.UUID) -> list[ProtocolContract]:
        return list(
            self._s.execute(select(ProtocolContract).where(ProtocolContract.contract_id == contract_id)).scalars()
        )

    def associations_of_protocol(self, protocol_id: uuid.UUID) -> list[ProtocolContract]:
        return list(
            self._s.execute(select(ProtocolContract).where(ProtocolContract.protocol_id == protocol_id)).scalars()
        )

    def candidate(self, association_id: uuid.UUID) -> CandidateRow | None:
        row = self._s.execute(
            select(ProtocolContract, Contract, Protocol)
            .join(Contract, Contract.id == ProtocolContract.contract_id)
            .join(Protocol, Protocol.id == ProtocolContract.protocol_id)
            .where(ProtocolContract.id == association_id)
        ).one_or_none()
        return CandidateRow(row[0], row[1], row[2]) if row else None

    def candidates_page(
        self,
        *,
        chain_id: int | None,
        protocol_id: uuid.UUID | None,
        eligibility: str | None,
        confidence: str | None,
        evidence_type: str | None,
        limit: int,
        cursor: uuid.UUID | None,
    ) -> Page[CandidateRow]:
        stmt = (
            select(ProtocolContract, Contract, Protocol)
            .join(Contract, Contract.id == ProtocolContract.contract_id)
            .join(Protocol, Protocol.id == ProtocolContract.protocol_id)
            .order_by(ProtocolContract.id.desc())
            .limit(limit + 1)
        )
        if chain_id is not None:
            stmt = stmt.where(Contract.chain_id == chain_id)
        if protocol_id is not None:
            stmt = stmt.where(ProtocolContract.protocol_id == protocol_id)
        if eligibility:
            stmt = stmt.where(ProtocolContract.research_eligibility == eligibility)
        if confidence:
            stmt = stmt.where(ProtocolContract.confidence == confidence)
        if evidence_type:
            stmt = stmt.where(ProtocolContract.evidence_type == evidence_type)
        if cursor:
            stmt = stmt.where(ProtocolContract.id < cursor)
        rows = [CandidateRow(r[0], r[1], r[2]) for r in self._s.execute(stmt).all()]
        return _page(rows, limit, lambda c: c.association.id)

    # observations (insert-only)
    def add_observation(self, values: dict[str, Any]) -> uuid.UUID | None:
        """Insert unless an observation with the same dedup key exists; returns the new id or None.

        The evidence class is always derived from the method (core/evidence.py), never supplied by callers."""
        values = {**values, "evidence_class": evidence_class_for(values["method"])}
        stmt = (
            insert(DiscoveryObservation)
            .values(**values)
            .on_conflict_do_nothing(index_elements=[DiscoveryObservation.dedup_key])
            .returning(DiscoveryObservation.id)
        )
        new_id: uuid.UUID | None = self._s.execute(stmt).scalar()
        return new_id

    def observation(self, observation_id: uuid.UUID) -> DiscoveryObservation | None:
        return self._s.get(DiscoveryObservation, observation_id)

    def observations_supporting(self, protocol_id: uuid.UUID, contract_id: uuid.UUID) -> list[DiscoveryObservation]:
        """Observations about this association plus contract-level evidence (e.g. on-chain code checks)."""
        return list(
            self._s.execute(
                select(DiscoveryObservation)
                .where(
                    or_(
                        (DiscoveryObservation.subject_type == "protocol_contract")
                        & (DiscoveryObservation.protocol_id == protocol_id)
                        & (DiscoveryObservation.contract_id == contract_id),
                        (DiscoveryObservation.subject_type == "contract")
                        & (DiscoveryObservation.contract_id == contract_id),
                    )
                )
                .order_by(DiscoveryObservation.observed_at, DiscoveryObservation.id)
            ).scalars()
        )

    def observations_of_protocol(self, protocol_id: uuid.UUID, limit: int = 500) -> list[DiscoveryObservation]:
        return list(
            self._s.execute(
                select(DiscoveryObservation)
                .where(DiscoveryObservation.protocol_id == protocol_id)
                .order_by(DiscoveryObservation.observed_at.desc())
                .limit(limit)
            ).scalars()
        )

    def observations_page(
        self,
        *,
        method: str | None,
        chain_id: int | None,
        contract_id: uuid.UUID | None,
        protocol_id: uuid.UUID | None,
        limit: int,
        cursor: uuid.UUID | None,
    ) -> Page[DiscoveryObservation]:
        stmt = select(DiscoveryObservation).order_by(DiscoveryObservation.id.desc()).limit(limit + 1)
        if method:
            stmt = stmt.where(DiscoveryObservation.method == method)
        if chain_id is not None:
            stmt = stmt.where(DiscoveryObservation.chain_id == chain_id)
        if contract_id is not None:
            stmt = stmt.where(DiscoveryObservation.contract_id == contract_id)
        if protocol_id is not None:
            stmt = stmt.where(DiscoveryObservation.protocol_id == protocol_id)
        if cursor:
            stmt = stmt.where(DiscoveryObservation.id < cursor)
        return _page(self._s.execute(stmt).scalars().all(), limit, lambda o: o.id)

    def watch_observations_after(
        self, chain_id: int, provider_id: str, watch_key: str, after_block: int
    ) -> list[DiscoveryObservation]:
        """Observations a cursor (chain, provider, watch) recorded above ``after_block``."""
        return list(
            self._s.execute(
                select(DiscoveryObservation)
                .where(
                    DiscoveryObservation.chain_id == chain_id,
                    DiscoveryObservation.provider_id == provider_id,
                    DiscoveryObservation.watch_key == watch_key,
                    DiscoveryObservation.block_number > after_block,
                    DiscoveryObservation.method != "reorg_retraction",
                )
                .order_by(DiscoveryObservation.block_number, DiscoveryObservation.id)
            ).scalars()
        )

    def retracted_ids(self, observation_ids: Sequence[uuid.UUID]) -> set[uuid.UUID]:
        if not observation_ids:
            return set()
        keys = [str(i) for i in observation_ids]
        found = self._s.execute(
            select(DiscoveryObservation.claim["retracts"].astext).where(
                DiscoveryObservation.method == "reorg_retraction",
                DiscoveryObservation.claim["retracts"].astext.in_(keys),
            )
        ).scalars()
        return {uuid.UUID(v) for v in found}

    def first_methods(self, contract_ids: list[uuid.UUID]) -> dict[tuple[uuid.UUID, uuid.UUID], str]:
        """Method of the earliest observation per (protocol, contract): how each candidate was first discovered."""
        if not contract_ids:
            return {}
        rows = self._s.execute(
            select(DiscoveryObservation.protocol_id, DiscoveryObservation.contract_id, DiscoveryObservation.method)
            .where(
                DiscoveryObservation.contract_id.in_(contract_ids),
                DiscoveryObservation.protocol_id.is_not(None),
                DiscoveryObservation.method != "reorg_retraction",
            )
            .order_by(DiscoveryObservation.observed_at, DiscoveryObservation.id)
        ).all()
        out: dict[tuple[uuid.UUID, uuid.UUID], str] = {}
        for protocol_id, contract_id, method in rows:
            if protocol_id is not None and contract_id is not None:
                out.setdefault((protocol_id, contract_id), method)
        return out

    def counts(self) -> dict[str, int]:
        def count(model: Any) -> int:
            value: int = self._s.execute(select(func.count()).select_from(model)).scalar_one()
            return value

        return {
            "protocols": count(Protocol),
            "contracts": count(Contract),
            "candidates": count(ProtocolContract),
            "observations": count(DiscoveryObservation),
        }


class IndexerRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def cursor_for_update(self, chain_id: int, provider_id: str, watch_key: str) -> IndexerCursor | None:
        return self._s.execute(
            select(IndexerCursor)
            .where(
                IndexerCursor.chain_id == chain_id,
                IndexerCursor.provider_id == provider_id,
                IndexerCursor.watch_key == watch_key,
            )
            .with_for_update()
        ).scalar_one_or_none()

    def insert_cursor_if_absent(self, values: dict[str, Any]) -> None:
        self._s.execute(insert(IndexerCursor).values(**values).on_conflict_do_nothing(constraint="uq_indexer_cursor"))

    def cursors(self, chain_id: int | None = None) -> list[IndexerCursor]:
        stmt = select(IndexerCursor).order_by(IndexerCursor.chain_id, IndexerCursor.watch_key)
        if chain_id is not None:
            stmt = stmt.where(IndexerCursor.chain_id == chain_id)
        return list(self._s.execute(stmt).scalars())


class CampaignRepository:
    def __init__(self, session: Session) -> None:
        self._s = session

    def get(self, campaign_id: uuid.UUID) -> Campaign | None:
        return self._s.get(Campaign, campaign_id)

    def get_for_update(self, campaign_id: uuid.UUID) -> Campaign | None:
        stmt = select(Campaign).where(Campaign.id == campaign_id).with_for_update()
        return self._s.execute(stmt).scalar_one_or_none()

    def add(self, campaign: Campaign) -> Campaign:
        self._s.add(campaign)
        self._s.flush()
        return campaign

    def search(self, *, status: str | None = None) -> list[Campaign]:
        stmt = select(Campaign).order_by(Campaign.created_at.desc())
        if status:
            stmt = stmt.where(Campaign.status == status)
        return list(self._s.execute(stmt).scalars())

    def lock_due(self, now: datetime, limit: int) -> list[Campaign]:
        return list(
            self._s.execute(
                select(Campaign)
                .where(Campaign.status == "active", Campaign.next_run_at <= now)
                .order_by(Campaign.next_run_at)
                .limit(limit)
                .with_for_update(skip_locked=True)
            ).scalars()
        )

    def lock_expired(self, now: datetime) -> list[Campaign]:
        return list(
            self._s.execute(
                select(Campaign)
                .where(Campaign.status.in_(["active", "paused"]), Campaign.expires_at <= now)
                .with_for_update(skip_locked=True)
            ).scalars()
        )

    def jobs_since(self, campaign_id: uuid.UUID, since: datetime) -> int:
        count: int = self._s.execute(
            select(func.count()).select_from(Job).where(Job.campaign_id == campaign_id, Job.created_at >= since)
        ).scalar_one()
        return count

    def recent_jobs(self, campaign_id: uuid.UUID, limit: int = 20) -> list[Job]:
        return list(
            self._s.execute(
                select(Job).where(Job.campaign_id == campaign_id).order_by(Job.created_at.desc()).limit(limit)
            ).scalars()
        )

    def add_approval(self, approval: Approval) -> Approval:
        self._s.add(approval)
        self._s.flush()
        return approval

    def approval(self, approval_id: uuid.UUID) -> Approval | None:
        return self._s.get(Approval, approval_id)


class ContractRepository:
    """Contract intelligence: contracts, immutable source snapshots/files, insert-only evidence, relations,
    acquisition attempts. Snapshots, files and evidence have no UPDATE path here."""

    def __init__(self, session: Session) -> None:
        self._s = session

    # contracts
    def get(self, contract_id: uuid.UUID) -> Contract | None:
        return self._s.get(Contract, contract_id)

    def at(self, chain_id: int, address: bytes) -> Contract | None:
        return self._s.execute(
            select(Contract).where(Contract.chain_id == chain_id, Contract.address == address)
        ).scalar_one_or_none()

    def insert_if_absent(self, chain_id: int, address: bytes) -> tuple[Contract, bool]:
        new_id: uuid.UUID | None = self._s.execute(
            insert(Contract)
            .values(id=_new_id(), chain_id=chain_id, address=address)
            .on_conflict_do_nothing(constraint="uq_contract_chain_address")
            .returning(Contract.id)
        ).scalar()
        found = self.at(chain_id, address)
        assert found is not None
        return found, new_id is not None

    def page(
        self, *, chain_id: int | None, verification_status: str | None, readiness: str | None, limit: int,
        cursor: uuid.UUID | None, address_prefix: str | None = None,
    ) -> Page[Contract]:  # fmt: skip
        stmt = select(Contract).order_by(Contract.id.desc()).limit(limit + 1)
        if address_prefix:
            stmt = stmt.where(func.encode(Contract.address, "hex").startswith(address_prefix, autoescape=True))
        if chain_id is not None:
            stmt = stmt.where(Contract.chain_id == chain_id)
        if verification_status:
            stmt = stmt.where(Contract.verification_status == verification_status)
        if readiness:
            stmt = stmt.where(Contract.analysis_readiness == readiness)
        if cursor:
            stmt = stmt.where(Contract.id < cursor)
        return _page(self._s.execute(stmt).scalars().all(), limit, lambda c: c.id)

    def due_for_change_check(self, now: datetime, chain_ids: list[int], limit: int) -> list[Contract]:
        return list(
            self._s.execute(
                select(Contract)
                .where(Contract.next_change_check_at <= now, Contract.chain_id.in_(chain_ids))
                .order_by(Contract.next_change_check_at)
                .limit(limit)
                .with_for_update(skip_locked=True)
            ).scalars()
        )

    # snapshots and files (immutable)
    def snapshot(self, snapshot_id: uuid.UUID) -> SourceSnapshot | None:
        return self._s.get(SourceSnapshot, snapshot_id)

    def snapshot_by_bundle(self, contract_id: uuid.UUID, bundle_sha256: bytes) -> SourceSnapshot | None:
        return self._s.execute(
            select(SourceSnapshot).where(
                SourceSnapshot.contract_id == contract_id, SourceSnapshot.bundle_sha256 == bundle_sha256
            )
        ).scalar_one_or_none()

    def snapshots_of(self, contract_id: uuid.UUID) -> list[SourceSnapshot]:
        return list(
            self._s.execute(
                select(SourceSnapshot)
                .where(SourceSnapshot.contract_id == contract_id)
                .order_by(SourceSnapshot.created_at.desc(), SourceSnapshot.id.desc())
            ).scalars()
        )

    def add_snapshot(self, values: dict[str, Any]) -> SourceSnapshot:
        row = SourceSnapshot(id=_new_id(), **values)
        self._s.add(row)
        self._s.flush()
        return row

    def add_file(self, values: dict[str, Any]) -> SourceFile:
        row = SourceFile(id=_new_id(), **values)
        self._s.add(row)
        return row

    def files_of(self, snapshot_id: uuid.UUID) -> list[SourceFile]:
        return list(
            self._s.execute(
                select(SourceFile).where(SourceFile.snapshot_id == snapshot_id).order_by(SourceFile.path)
            ).scalars()
        )

    def file(self, file_id: uuid.UUID) -> SourceFile | None:
        return self._s.get(SourceFile, file_id)

    # evidence (insert-only) and relations
    def add_evidence(self, values: dict[str, Any]) -> ContractEvidence:
        row = ContractEvidence(id=_new_id(), **values)
        self._s.add(row)
        self._s.flush()
        return row

    def evidence_of(self, contract_id: uuid.UUID, methods: Sequence[str] | None = None) -> list[ContractEvidence]:
        stmt = select(ContractEvidence).where(ContractEvidence.contract_id == contract_id)
        if methods:
            stmt = stmt.where(ContractEvidence.method.in_(list(methods)))
        return list(self._s.execute(stmt.order_by(ContractEvidence.created_at, ContractEvidence.id)).scalars())

    def relations_of(self, contract_id: uuid.UUID) -> list[ContractRelation]:
        return list(
            self._s.execute(
                select(ContractRelation)
                .where(
                    or_(
                        ContractRelation.from_contract_id == contract_id, ContractRelation.to_contract_id == contract_id
                    )
                )
                .order_by(ContractRelation.observed_at, ContractRelation.id)
            ).scalars()
        )

    def current_relations(self, from_contract_id: uuid.UUID, relation: str) -> list[ContractRelation]:
        return list(
            self._s.execute(
                select(ContractRelation).where(
                    ContractRelation.from_contract_id == from_contract_id,
                    ContractRelation.relation == relation,
                    ContractRelation.status == "current",
                )
            ).scalars()
        )

    def add_relation(self, values: dict[str, Any]) -> ContractRelation:
        row = ContractRelation(id=_new_id(), **values)
        self._s.add(row)
        self._s.flush()
        return row

    # acquisition attempts
    def add_acquisition(self, values: dict[str, Any]) -> SourceAcquisition:
        row = SourceAcquisition(id=_new_id(), **values)
        self._s.add(row)
        self._s.flush()
        return row

    def acquisitions_of(self, contract_id: uuid.UUID, limit: int = 50) -> list[SourceAcquisition]:
        return list(
            self._s.execute(
                select(SourceAcquisition)
                .where(SourceAcquisition.contract_id == contract_id)
                .order_by(SourceAcquisition.started_at.desc())
                .limit(limit)
            ).scalars()
        )


class AnalysisRepository:
    """Analyzer runs and their warnings (warnings are insert-only)."""

    def __init__(self, session: Session) -> None:
        self._s = session

    def run(self, run_id: uuid.UUID) -> ToolRun | None:
        return self._s.get(ToolRun, run_id)

    def add_run(self, values: dict[str, Any]) -> ToolRun:
        row = ToolRun(id=_new_id(), **values)
        self._s.add(row)
        self._s.flush()
        return row

    def runs_of_snapshot(self, snapshot_id: uuid.UUID) -> list[ToolRun]:
        stmt = select(ToolRun).where(ToolRun.snapshot_id == snapshot_id)
        return list(self._s.execute(stmt.order_by(ToolRun.started_at.desc(), ToolRun.id.desc())).scalars())

    def runs_page(
        self, *, tool: str | None, status: str | None, job_id: uuid.UUID | None, limit: int, cursor: uuid.UUID | None
    ) -> Page[tuple[ToolRun, Contract]]:
        stmt = (
            select(ToolRun, Contract)
            .join(SourceSnapshot, SourceSnapshot.id == ToolRun.snapshot_id)
            .join(Contract, Contract.id == SourceSnapshot.contract_id)
            .order_by(ToolRun.id.desc())
            .limit(limit + 1)
        )
        if tool:
            stmt = stmt.where(ToolRun.tool == tool)
        if status:
            stmt = stmt.where(ToolRun.status == status)
        if job_id is not None:
            stmt = stmt.where(ToolRun.job_id == job_id)
        if cursor:
            stmt = stmt.where(ToolRun.id < cursor)
        rows = [(run, contract) for run, contract in self._s.execute(stmt).all()]
        return _page(rows, limit, lambda r: r[0].id)

    def runs_of_job(self, job_id: uuid.UUID) -> list[ToolRun]:
        return list(self._s.execute(select(ToolRun).where(ToolRun.job_id == job_id)).scalars())

    def completed_run(
        self, snapshot_id: uuid.UUID, tool: str, version: str, profile_id: str, image_digest: str | None = None
    ) -> ToolRun | None:
        return (
            self._s.execute(
                select(ToolRun)
                .where(
                    ToolRun.snapshot_id == snapshot_id,
                    ToolRun.tool == tool,
                    ToolRun.tool_version == version,
                    ToolRun.profile_id == profile_id,
                    ToolRun.image_digest.is_not_distinct_from(image_digest),
                    ToolRun.status.in_(("COMPLETED", "COMPLETED_WITH_ERRORS")),
                )
                .order_by(ToolRun.started_at)
                .limit(1)
            )
            .scalars()
            .first()
        )

    def add_warnings(self, rows: list[dict[str, Any]]) -> None:
        if rows:
            self._s.execute(insert(ToolFinding), [{"id": _new_id(), **row} for row in rows])

    def warnings(self, run_id: uuid.UUID, *, limit: int, cursor: uuid.UUID | None) -> Page[ToolFinding]:
        stmt = select(ToolFinding).where(ToolFinding.tool_run_id == run_id).order_by(ToolFinding.id).limit(limit + 1)
        if cursor:
            stmt = stmt.where(ToolFinding.id > cursor)
        return _page(self._s.execute(stmt).scalars().all(), limit, lambda w: w.id)


class FindingRepository:
    """Findings, their sources and review history, and AI runs/proposals."""

    def __init__(self, session: Session) -> None:
        self._s = session

    def add[R](self, row: R) -> R:
        self._s.add(row)
        self._s.flush()
        return row

    def lock_contract(self, contract_id: uuid.UUID) -> Contract:
        """Serializes ingestion per contract, so two runs cannot create the same finding twice."""
        return self._s.execute(
            select(Contract)
            .where(Contract.id == contract_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ).scalar_one()

    def get(self, finding_id: uuid.UUID) -> Finding | None:
        return self._s.get(Finding, finding_id)

    def get_for_update(self, finding_id: uuid.UUID) -> Finding | None:
        stmt = select(Finding).where(Finding.id == finding_id).with_for_update()
        return self._s.execute(stmt.execution_options(populate_existing=True)).scalar_one_or_none()

    def of_snapshot(self, snapshot_id: uuid.UUID, *, lock: bool = False) -> list[Finding]:
        stmt = select(Finding).where(Finding.snapshot_id == snapshot_id).order_by(Finding.id)
        if lock:  # ascending ids, the same order as every other multi-row lock on findings
            stmt = stmt.with_for_update().execution_options(populate_existing=True)
        return list(self._s.execute(stmt).scalars())

    def tools_of_snapshot(self, snapshot_id: uuid.UUID) -> set[str]:
        stmt = select(ToolRun.tool).where(ToolRun.snapshot_id == snapshot_id)
        return set(self._s.execute(stmt.distinct()).scalars())

    def add_findings(self, rows: list[Finding]) -> None:
        self._s.add_all(rows)
        self._s.flush()

    # sources (insert-only)
    def warnings_of_run(self, run_id: uuid.UUID) -> list[ToolFinding]:
        stmt = select(ToolFinding).where(ToolFinding.tool_run_id == run_id).order_by(ToolFinding.id)
        return list(self._s.execute(stmt).scalars())

    def linked_warning_ids(self, run_id: uuid.UUID) -> set[uuid.UUID]:
        stmt = select(FindingSource.tool_finding_id).join(ToolFinding).where(ToolFinding.tool_run_id == run_id)
        return set(self._s.execute(stmt).scalars())

    def link_sources(self, pairs: list[tuple[uuid.UUID, uuid.UUID]]) -> None:
        if pairs:
            self._s.execute(insert(FindingSource), [{"tool_finding_id": w, "finding_id": f} for w, f in pairs])

    def sources(self, finding_ids: Sequence[uuid.UUID]) -> list[tuple[uuid.UUID, ToolFinding, ToolRun]]:
        stmt = (
            select(FindingSource.finding_id, ToolFinding, ToolRun)
            .join(ToolFinding, ToolFinding.id == FindingSource.tool_finding_id)
            .join(ToolRun, ToolRun.id == ToolFinding.tool_run_id)
            .where(FindingSource.finding_id.in_(list(finding_ids)))
            .order_by(ToolFinding.id)
        )
        return [(row[0], row[1], row[2]) for row in self._s.execute(stmt)]

    def snapshot_source_facts(self, snapshot_id: uuid.UUID) -> list[tuple[uuid.UUID, str, str]]:
        """(finding id, tool, confidence as reported) for every warning behind the findings of one snapshot."""
        stmt = (
            select(FindingSource.finding_id, ToolRun.tool, ToolFinding.tool_confidence)
            .join(ToolFinding, ToolFinding.id == FindingSource.tool_finding_id)
            .join(ToolRun, ToolRun.id == ToolFinding.tool_run_id)
            .join(Finding, Finding.id == FindingSource.finding_id)
            .where(Finding.snapshot_id == snapshot_id)
        )
        return [(row[0], row[1], row[2]) for row in self._s.execute(stmt)]

    def complete_tools(self, snapshot_id: uuid.UUID) -> set[str]:
        """Tools with an error-free run: only their silence about a place means something."""
        stmt = select(ToolRun.tool).where(ToolRun.snapshot_id == snapshot_id, ToolRun.status == "COMPLETED")
        return set(self._s.execute(stmt.distinct()).scalars())

    def completed_runs(self) -> list[uuid.UUID]:
        stmt = select(ToolRun.id).where(ToolRun.status.in_(("COMPLETED", "COMPLETED_WITH_ERRORS")))
        return list(self._s.execute(stmt.order_by(ToolRun.started_at, ToolRun.id)).scalars())

    def next_snapshots(self, snapshot_id: uuid.UUID) -> list[uuid.UUID]:
        stmt = select(SourceSnapshot.id).where(SourceSnapshot.supersedes_snapshot_id == snapshot_id)
        return list(self._s.execute(stmt).scalars())

    def is_current_implementation(self, contract_id: uuid.UUID) -> bool:
        stmt = select(ContractRelation.id).where(
            ContractRelation.to_contract_id == contract_id,
            ContractRelation.relation == "implementation",
            ContractRelation.status == "current",
        )
        return self._s.execute(stmt.limit(1)).first() is not None

    # read models
    def page(
        self,
        filters: dict[str, Any],
        *,
        chain_id: int | None,
        current_only: bool,
        limit: int,
        cursor: tuple[int, uuid.UUID] | None,
    ) -> Page[tuple[Finding, Contract]]:
        # A source version belongs to one contract, so the second condition implies the first. Asking for both makes
        # PostgreSQL expect almost no rows and sort the whole table instead of reading ix_finding_queue.
        same = (
            Contract.latest_snapshot_id == Finding.snapshot_id if current_only else Contract.id == Finding.contract_id
        )
        stmt = select(Finding, Contract).join(Contract, same)
        for column, value in filters.items():
            if value is not None:
                stmt = stmt.where(getattr(Finding, column) == value)
        if chain_id is not None:
            stmt = stmt.where(Contract.chain_id == chain_id)
        if cursor is not None:
            points, last = cursor
            stmt = stmt.where(Finding.priority <= points, or_(Finding.priority < points, Finding.id > last))
        rows = self._s.execute(stmt.order_by(Finding.priority.desc(), Finding.id).limit(limit + 1)).all()
        return _page([(r[0], r[1]) for r in rows], limit, lambda r: f"{r[0].priority}:{r[0].id}")

    def groups(self, by: str, *, contract_id: uuid.UUID | None, limit: int) -> list[dict[str, Any]]:
        """Counts per group over current source versions. Grouping never merges or hides a finding."""
        options: dict[str, list[Any]] = {
            "rule": [Finding.rule_id],
            "function": [Finding.contract_id, Finding.path, Finding.contract_name, Finding.function_name],
            "code": [Finding.code_key, Finding.rule_id, Finding.function_name],
        }
        columns = options[by]
        stmt = (
            select(
                *columns,
                func.count().label("findings"),
                func.count(Finding.contract_id.distinct()).label("contracts"),
                func.max(Finding.priority).label("top_priority"),
                func.array_agg(aggregate_order_by(Finding.id, Finding.priority.desc(), Finding.id))[1:100].label(
                    "finding_ids"
                ),
            )
            .join(Contract, Contract.id == Finding.contract_id)
            .where(Finding.snapshot_id == Contract.latest_snapshot_id)
            .group_by(*columns)
            .order_by(func.count().desc(), func.max(Finding.priority).desc(), *columns)
            .limit(limit)
        )
        if contract_id is not None:
            stmt = stmt.where(Finding.contract_id == contract_id)
        return [dict(row._mapping) for row in self._s.execute(stmt)]

    def related(self, finding: Finding, limit: int) -> list[tuple[str, Finding]]:
        """(reason, finding) pairs from stored attributes: same function, same rule, same code elsewhere."""
        here = [Finding.snapshot_id == finding.snapshot_id]
        queries: list[tuple[str, list[Any]]] = [
            ("same_rule_in_contract", [*here, Finding.rule_id == finding.rule_id]),
            ("same_code_in_other_contract",
             [Finding.code_key == finding.code_key, Finding.contract_id != finding.contract_id]),
            ("other_version", [Finding.dedup_key == finding.dedup_key]),
        ]  # fmt: skip
        if finding.function_name is not None:
            same = [Finding.path == finding.path, Finding.contract_name == finding.contract_name]
            queries.insert(0, ("same_function", [*here, *same, Finding.function_name == finding.function_name]))
        out: list[tuple[str, Finding]] = []
        for reason, where in queries:
            stmt = select(Finding).where(*where, Finding.id != finding.id)
            stmt = stmt.order_by(Finding.priority.desc(), Finding.id).limit(limit)
            out.extend((reason, row) for row in self._s.execute(stmt).scalars())
        return out

    def duplicates_of(self, finding_id: uuid.UUID) -> list[Finding]:
        stmt = select(Finding).where(Finding.duplicate_of_id == finding_id).order_by(Finding.id)
        return list(self._s.execute(stmt).scalars())

    def links_of(self, finding_id: uuid.UUID) -> list[FindingLink]:
        stmt = select(FindingLink).where(
            or_(FindingLink.finding_a_id == finding_id, FindingLink.finding_b_id == finding_id)
        )
        return list(self._s.execute(stmt.order_by(FindingLink.id)).scalars())

    def link_exists(self, a: uuid.UUID, b: uuid.UUID, kind: str) -> bool:
        stmt = select(FindingLink.id).where(
            FindingLink.finding_a_id == a, FindingLink.finding_b_id == b, FindingLink.kind == kind
        )
        return self._s.execute(stmt).first() is not None

    def changes_of(self, finding_id: uuid.UUID) -> list[FindingChange]:
        stmt = select(FindingChange).where(FindingChange.finding_id == finding_id).order_by(FindingChange.id)
        return list(self._s.execute(stmt).scalars())

    def annotations_of(self, finding_id: uuid.UUID) -> list[FindingAnnotation]:
        stmt = select(FindingAnnotation).where(FindingAnnotation.finding_id == finding_id)
        return list(self._s.execute(stmt.order_by(FindingAnnotation.id)).scalars())

    def annotation_for_update(self, annotation_id: uuid.UUID) -> FindingAnnotation | None:
        return self._s.get(FindingAnnotation, annotation_id, with_for_update=True, populate_existing=True)

    def known_issues_of(self, finding_id: uuid.UUID) -> list[KnownIssueMatch]:
        stmt = select(KnownIssueMatch).where(KnownIssueMatch.finding_id == finding_id).order_by(KnownIssueMatch.id)
        return list(self._s.execute(stmt).scalars())

    def known_issue_for_update(self, match_id: uuid.UUID) -> KnownIssueMatch | None:
        return self._s.get(KnownIssueMatch, match_id, with_for_update=True, populate_existing=True)

    # AI runs and proposals
    def ai_run(self, run_id: uuid.UUID) -> AiRun | None:
        return self._s.get(AiRun, run_id)

    def ai_output(self, output_id: uuid.UUID, *, lock: bool = False) -> AiOutput | None:
        return self._s.get(AiOutput, output_id, with_for_update=lock or None, populate_existing=lock)

    def ai_outputs_of(self, finding_id: uuid.UUID) -> list[AiOutput]:
        stmt = select(AiOutput).where(AiOutput.finding_id == finding_id).order_by(AiOutput.id)
        return list(self._s.execute(stmt).scalars())

    def source_reviews_of(self, snapshot_id: uuid.UUID) -> tuple[list[AiRun], list[AiOutput]]:
        """Reviews of the whole source version, newest first, and their proposals in the order they were made."""
        whole = (AiRun.snapshot_id == snapshot_id, AiRun.finding_id.is_(None))
        runs = select(AiRun).where(*whole).order_by(AiRun.started_at.desc(), AiRun.id.desc())
        outputs = select(AiOutput).join(AiRun, AiRun.id == AiOutput.ai_run_id).where(*whole).order_by(AiOutput.id)
        return list(self._s.execute(runs).scalars()), list(self._s.execute(outputs).scalars())

    def ai_cost_since(self, moment: datetime) -> Decimal:
        stmt = select(func.coalesce(func.sum(AiRun.cost_usd), 0)).where(AiRun.started_at >= moment)
        return Decimal(self._s.execute(stmt).scalar_one())

    def ai_runs_of(self, finding_id: uuid.UUID) -> list[AiRun]:
        stmt = select(AiRun).where(AiRun.finding_id == finding_id).order_by(AiRun.started_at, AiRun.id)
        return list(self._s.execute(stmt).scalars())


class ValidationRepository:
    """Validation runs. Finished runs are never updated."""

    def __init__(self, session: Session) -> None:
        self._s = session

    def add[R](self, row: R) -> R:
        self._s.add(row)
        self._s.flush()
        return row

    def scope_decision(self, decision_id: uuid.UUID) -> ScopeDecision | None:
        return self._s.get(ScopeDecision, decision_id)

    def run(self, run_id: uuid.UUID) -> tuple[ValidationRun, Job] | None:
        stmt = select(ValidationRun, Job).join(Job, Job.id == ValidationRun.job_id).where(ValidationRun.id == run_id)
        row = self._s.execute(stmt).first()
        return (row[0], row[1]) if row else None

    def run_of_job(self, job_id: uuid.UUID, *, lock: bool = False) -> ValidationRun | None:
        stmt = select(ValidationRun).where(ValidationRun.job_id == job_id)
        if lock:
            stmt = stmt.with_for_update().execution_options(populate_existing=True)
        return self._s.execute(stmt).scalar_one_or_none()

    def runs_page(
        self, *, finding_id: uuid.UUID | None, fixture_id: str | None, limit: int, cursor: uuid.UUID | None
    ) -> Page[tuple[ValidationRun, Job]]:
        stmt = select(ValidationRun, Job).join(Job, Job.id == ValidationRun.job_id)
        if finding_id is not None:
            stmt = stmt.where(ValidationRun.finding_id == finding_id)
        if fixture_id is not None:
            stmt = stmt.where(ValidationRun.fixture_id == fixture_id)
        if cursor is not None:
            stmt = stmt.where(ValidationRun.id < cursor)
        rows = self._s.execute(stmt.order_by(ValidationRun.id.desc()).limit(limit + 1)).all()
        return _page([(r[0], r[1]) for r in rows], limit, lambda r: str(r[0].id))

    def newest_result(self, finding_id: uuid.UUID) -> str | None:
        """Result of the newest test of the finding's own code that reached one. Fixture runs never count."""
        stmt = select(ValidationRun.result).where(
            ValidationRun.validated_finding_id == finding_id, ValidationRun.result.in_(VALIDATION_CONCLUSIVE)
        )
        stmt = stmt.order_by(ValidationRun.finished_at.desc(), ValidationRun.id.desc())
        return self._s.execute(stmt.limit(1)).scalar_one_or_none()


class ScopeRepository:
    """Disclosure programmes, versions of their rules, assets, re-checks and scope decisions."""

    def __init__(self, session: Session) -> None:
        self._s = session

    def add[R](self, row: R) -> R:
        self._s.add(row)
        self._s.flush()
        return row

    def freeze(self) -> None:
        """No version, decision or re-check can be written until this transaction ends."""
        self._s.execute(text("LOCK TABLE program_policy, policy_check IN SHARE MODE"))

    def program(self, program_id: uuid.UUID, *, lock: bool = False) -> BountyProgram | None:
        return self._s.get(BountyProgram, program_id, with_for_update=lock or None)

    def program_by_slug(self, slug: str) -> BountyProgram | None:
        return self._s.execute(select(BountyProgram).where(BountyProgram.slug == slug)).scalar_one_or_none()

    def programs(self) -> list[BountyProgram]:
        return list(self._s.execute(select(BountyProgram).order_by(BountyProgram.slug)).scalars())

    def policy(self, policy_id: uuid.UUID, *, lock: bool = False) -> ProgramPolicy | None:
        return self._s.get(ProgramPolicy, policy_id, with_for_update=lock or None, populate_existing=lock)

    def policies(self, program_ids: list[uuid.UUID]) -> list[ProgramPolicy]:
        stmt = select(ProgramPolicy).where(ProgramPolicy.program_id.in_(program_ids))
        stmt = stmt.order_by(ProgramPolicy.program_id, ProgramPolicy.version)
        return list(self._s.execute(stmt.execution_options(populate_existing=True)).scalars())

    def programs_naming(self, chain_id: int, address: bytes) -> list[uuid.UUID]:
        """Programmes of which any version, old or new, names this address."""
        stmt = select(ProgramPolicy.program_id).join(ProgramAsset, ProgramAsset.policy_id == ProgramPolicy.id)
        stmt = stmt.where(ProgramAsset.chain_id == chain_id, ProgramAsset.address == address)
        return list(self._s.execute(stmt.distinct()).scalars())

    def assets(self, policy_ids: list[uuid.UUID]) -> list[ProgramAsset]:
        stmt = select(ProgramAsset).where(ProgramAsset.policy_id.in_(policy_ids)).order_by(ProgramAsset.id)
        return list(self._s.execute(stmt).scalars())

    def checks(self, policy_ids: list[uuid.UUID]) -> list[PolicyCheck]:
        stmt = select(PolicyCheck).where(PolicyCheck.policy_id.in_(policy_ids)).order_by(PolicyCheck.id)
        return list(self._s.execute(stmt).scalars())


class ReportRepository:
    """Report drafts, their insert-only revisions and exports, and submission permissions."""

    def __init__(self, session: Session) -> None:
        self._s = session

    def add[R](self, row: R) -> R:
        self._s.add(row)
        self._s.flush()
        return row

    def report(self, report_id: uuid.UUID, *, lock: bool = False) -> ReportDraft | None:
        return self._s.get(ReportDraft, report_id, with_for_update=lock or None, populate_existing=lock)

    def open_report(self, program_id: uuid.UUID, finding_id: uuid.UUID) -> ReportDraft | None:
        stmt = select(ReportDraft).where(
            ReportDraft.program_id == program_id,
            ReportDraft.finding_id == finding_id,
            ReportDraft.status != "withdrawn",
        )
        return self._s.execute(stmt).scalar_one_or_none()

    def reports_page(
        self, *, finding_id: uuid.UUID | None, status: str | None, limit: int, cursor: uuid.UUID | None
    ) -> Page[ReportDraft]:
        stmt = select(ReportDraft)
        if finding_id is not None:
            stmt = stmt.where(ReportDraft.finding_id == finding_id)
        if status is not None:
            stmt = stmt.where(ReportDraft.status == status)
        if cursor is not None:
            stmt = stmt.where(ReportDraft.id < cursor)
        rows = list(self._s.execute(stmt.order_by(ReportDraft.id.desc()).limit(limit + 1)).scalars())
        return _page(rows, limit, lambda r: str(r.id))

    def revision(self, report_id: uuid.UUID, revision: int) -> ReportRevision | None:
        stmt = select(ReportRevision).where(ReportRevision.report_id == report_id, ReportRevision.revision == revision)
        return self._s.execute(stmt).scalar_one_or_none()

    def revisions(self, report_id: uuid.UUID) -> list[ReportRevision]:
        stmt = select(ReportRevision).where(ReportRevision.report_id == report_id).order_by(ReportRevision.revision)
        return list(self._s.execute(stmt).scalars())

    def labels(self, report_ids: list[uuid.UUID]) -> dict[uuid.UUID, tuple[str, str]]:
        """Title of the current revision and name of the programme, for lists."""
        stmt = (
            select(ReportDraft.id, ReportRevision.content["title"].astext, BountyProgram.name)
            .join(
                ReportRevision,
                and_(ReportRevision.report_id == ReportDraft.id, ReportRevision.revision == ReportDraft.revision),
            )
            .join(BountyProgram, BountyProgram.id == ReportDraft.program_id)
            .where(ReportDraft.id.in_(report_ids))
        )
        return {row[0]: (row[1], row[2]) for row in self._s.execute(stmt).all()}

    def exports(self, report_id: uuid.UUID) -> list[ReportExport]:
        stmt = select(ReportExport).where(ReportExport.report_id == report_id).order_by(ReportExport.id)
        return list(self._s.execute(stmt).scalars())

    def export(self, export_id: uuid.UUID) -> ReportExport | None:
        return self._s.get(ReportExport, export_id)

    def submissions(self, report_id: uuid.UUID) -> list[ReportSubmission]:
        stmt = select(ReportSubmission).where(ReportSubmission.report_id == report_id).order_by(ReportSubmission.id)
        return list(self._s.execute(stmt).scalars())

    def submission(self, submission_id: uuid.UUID) -> ReportSubmission | None:
        """Locked: a permission is used once."""
        return self._s.get(ReportSubmission, submission_id, with_for_update=True, populate_existing=True)


def _new_id() -> uuid.UUID:
    return uuid7()
