"""Audit writer and chain verifier.

Each row stores ``row_hash = sha256(prev_hash || canonical_json(row))``. Writers serialize on a transaction-
scoped advisory lock so the chain has no forks. UPDATE/DELETE/TRUNCATE are rejected by a database trigger.
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import Connection, Engine
from sqlalchemy import event as sa_event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, SessionTransaction

from sentinel.core.ids import uuid7
from sentinel.core.logging import correlation_id_var
from sentinel.db.models import AuditEvent
from sentinel.db.repositories import AuditRepository, Page

logger = logging.getLogger("sentinel.audit")
ActorType = Literal["user", "system", "worker", "ai"]
_SENSITIVE_KEYS = ("password", "secret", "token", "authorization", "cookie", "csrf", "api_key", "apikey")


def _sanitize(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(k): ("***" if any(s in str(k).lower() for s in _SENSITIVE_KEYS) else _sanitize(v))
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return [_sanitize(v) for v in value]
    if isinstance(value, str | int | float | bool) or value is None:
        return value
    return str(value)


def _canonical(event: AuditEvent) -> bytes:
    body = {
        "event_id": str(event.event_id),
        "occurred_at": event.occurred_at.astimezone(UTC).isoformat(),
        "actor_type": event.actor_type,
        "actor_id": str(event.actor_id) if event.actor_id else None,
        "action": event.action,
        "object_type": event.object_type,
        "object_id": event.object_id,
        "correlation_id": event.correlation_id,
        "details": event.details,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _chain_hash(prev: bytes | None, event: AuditEvent) -> bytes:
    return hashlib.sha256((prev or b"") + _canonical(event)).digest()


def record(
    session: Session,
    *,
    actor_type: ActorType,
    actor_id: uuid.UUID | None,
    action: str,
    object_type: str,
    object_id: str | None,
    details: dict[str, Any] | None = None,
) -> AuditEvent:
    """Append one audit event in the caller's transaction (it commits or rolls back with the command)."""
    repo = AuditRepository(session)
    repo.lock_chain()
    prev = repo.last_hash()
    event = AuditEvent(
        event_id=uuid7(),
        occurred_at=datetime.now(UTC),
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        object_type=object_type,
        object_id=object_id,
        correlation_id=correlation_id_var.get(),
        details=_sanitize(details or {}),
        prev_hash=prev,
    )
    event.row_hash = _chain_hash(prev, event)
    return repo.add(event)


def _engine_of(session: Session) -> Engine:
    bind = session.get_bind()
    return bind.engine if isinstance(bind, Connection) else bind


def _append_independently(engine: Engine, fields: dict[str, Any]) -> None:
    with Session(bind=engine) as own, own.begin():
        record(own, **fields)


def record_durable(
    session: Session,
    *,
    actor_type: ActorType,
    actor_id: uuid.UUID | None,
    action: str,
    object_type: str,
    object_id: str | None,
    details: dict[str, Any] | None = None,
) -> None:
    """Append an event that survives a rollback of the caller's transaction (e.g. policy denials).

    Normally the event is committed at once in its own short transaction. If the caller's transaction already holds
    the chain lock (it appended events itself), a second transaction would wait for it forever; then the event is
    written in the caller's transaction and, should that transaction end without a commit (rollback or close), it
    is appended again independently. Exactly one copy persists either way.
    """
    fields: dict[str, Any] = {
        "actor_type": actor_type,
        "actor_id": actor_id,
        "action": action,
        "object_type": object_type,
        "object_id": object_id,
        "details": details,
    }
    engine = _engine_of(session)
    if not AuditRepository(session).holds_chain_lock():
        try:
            _append_independently(engine, fields)
            return
        except IntegrityError:
            pass  # refers to a row only the caller's transaction can see: fall back to the caller's transaction
    record(session, **fields)
    state = {"committed": False, "done": False}

    def _committed(_: Session) -> None:
        state["committed"] = True

    def _ended(_: Session, transaction: SessionTransaction) -> None:
        if state["done"] or transaction.parent is not None or transaction.nested:
            return
        state["done"] = True
        if not state["committed"]:
            try:
                _append_independently(engine, fields)
            except Exception:  # noqa: BLE001 - never mask the caller's own error; make the loss visible instead
                logger.error("durable audit event could not be written", extra={"action": action})

    sa_event.listen(session, "after_commit", _committed)
    sa_event.listen(session, "after_transaction_end", _ended)


@dataclass(frozen=True)
class ChainVerification:
    ok: bool
    checked: int
    first_bad_id: int | None = None


def verify_chain(session: Session) -> ChainVerification:
    prev: bytes | None = None
    checked = 0
    for event in AuditRepository(session).iterate():
        if event.prev_hash != prev or event.row_hash != _chain_hash(prev, event):
            return ChainVerification(ok=False, checked=checked, first_bad_id=event.id)
        prev = event.row_hash
        checked += 1
    return ChainVerification(ok=True, checked=checked)


def list_events(session: Session, *, action: str | None, limit: int, cursor: int | None) -> Page[AuditEvent]:
    return AuditRepository(session).page(action=action, limit=limit, cursor=cursor)
