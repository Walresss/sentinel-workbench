"""Scope gate (ADR-041, ADR-042): is this contract part of a programme, and may it be tested?

The default answer is no. It becomes yes only through the newest version of a programme's published rules that names
the exact contract, permits local testing, was approved by a lead other than its author, has not expired and was
compared with the official source within the last days. A contract being public, or a person asking for the test, is
never a reason. Every answer that something depends on is stored first.

Two things are answered: ``membership`` (is the contract in scope, as the rules say) and ``result`` (may a local test
run). Reports need the first, validations the second.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import groupby
from typing import Literal

from sqlalchemy.orm import Session

from sentinel.audit import service as audit
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import Contract, PolicyCheck, ProgramAsset, ProgramPolicy, ScopeDecision
from sentinel.db.repositories import ContractRepository, ScopeRepository

MAX_CHECK_AGE = timedelta(days=7)
Stage = Literal["request", "execution", "report"]
IN, OUT, UNKNOWN = "in_scope", "out_of_scope", "unknown"


@dataclass(frozen=True)
class PolicyView:
    """One version of a programme's rules, seen from one contract."""

    policy: ProgramPolicy
    named: frozenset[bool]  # {True}: listed as eligible, {False}: as excluded, both: contradiction, empty: not named
    checks: tuple[PolicyCheck, ...] = ()

    @property
    def last_checked(self) -> datetime:
        """When a person last found the official source unchanged (recording it counts as the first time)."""
        return max([self.policy.checked_at, *(c.checked_at for c in self.checks if c.outcome == "unchanged")])

    def stale(self, now: datetime) -> str | None:
        """Why this version can no longer be relied on, if so."""
        if any(c.outcome == "changed" for c in self.checks):
            return "the official source has changed since this version was read"
        if not self.policy.checked_at <= now < self.policy.valid_until:
            return f"it was valid until {self.policy.valid_until:%Y-%m-%d}"
        if now - self.last_checked > MAX_CHECK_AGE:
            return f"the official source was last checked on {self.last_checked:%Y-%m-%d}"
        return None


@dataclass(frozen=True)
class ScopeAnswer:
    result: str
    membership: str
    reason: str
    policy_ids: tuple[uuid.UUID, ...] = ()

    @property
    def allowed(self) -> bool:
        return self.result == "IN_SCOPE"


def decide(views: Sequence[PolicyView], now: datetime) -> ScopeAnswer:
    """Pure decision over every version that concerns one contract. Short of one clear, current permission it is a no.

    A newer version, even an unapproved one, means that the rules may have changed: the older one permits nothing any
    more. The older one still forbids, so nobody can lift a prohibition alone by recording a new version.
    """
    denied: list[PolicyView] = []
    current: list[PolicyView] = []
    waiting: list[PolicyView] = []
    stale: list[tuple[PolicyView, str]] = []
    for _, group in groupby(sorted(views, key=lambda v: (v.policy.program_id, v.policy.version)), _program):
        versions = list(group)
        # Once approved, a version replaces all before it for good, even if it is withdrawn later.
        replaced = max((v.policy.version for v in versions if _was_approved(v.policy)), default=0)
        live = [v for v in versions if v.policy.status in ("pending", "approved") and v.policy.version >= replaced]
        if not live:
            continue
        newest = live[-1]
        approved = next((v for v in reversed(live) if v.policy.status == "approved"), None)
        denied += [v for v in live if v in (newest, approved) and False in v.named]
        if newest is not approved:
            if any(v is not None and True in v.named for v in (newest, approved)):
                waiting.append(newest)
        elif True in newest.named:
            if (why := newest.stale(now)) is None:
                current.append(newest)
            else:
                stale.append((newest, why))

    def answer(result: str, membership: str, reason: str, basis: Sequence[PolicyView]) -> ScopeAnswer:
        return ScopeAnswer(result, membership, reason, tuple(sorted(v.policy.id for v in basis)))

    if denied and current:
        return answer(
            "AMBIGUOUS", UNKNOWN, "the rules name this contract both as eligible and as excluded", [*denied, *current]
        )
    if denied:
        return answer("OUT_OF_SCOPE", OUT, "the programme rules exclude this contract", denied)
    if not current:
        if stale:
            return answer("STALE", UNKNOWN, f"the rules must be read again: {stale[0][1]}", [view for view, _ in stale])
        if waiting:
            return answer(
                "UNKNOWN", UNKNOWN, f"{len(waiting)} version(s) of programme rules wait for a lead's approval", waiting
            )
        return answer(
            "UNKNOWN", UNKNOWN, "no programme rules name this contract; being public is not permission to test it", []
        )
    active = [v for v in current if v.policy.program_status == "active"]
    if not active:
        closed = any(v.policy.program_status in ("paused", "closed") for v in current)
        if closed:
            return answer("NOT_PERMITTED", UNKNOWN, "the programme is paused or closed", current)
        return answer("AMBIGUOUS", UNKNOWN, "the source does not say whether the programme is active", current)
    testing = {v.policy.local_testing for v in active}
    if testing == {"permitted"}:
        return answer("IN_SCOPE", IN, "current, approved programme rules permit local testing of this contract", active)
    if testing == {"forbidden"}:
        return answer("NOT_PERMITTED", IN, "the programme rules forbid testing of this kind", active)
    if testing == {"not_stated"}:
        return answer("AMBIGUOUS", IN, "the programme rules do not say whether local testing is permitted", active)
    return answer("AMBIGUOUS", IN, "current programme rules disagree about local testing", active)


def _program(view: PolicyView) -> uuid.UUID:
    return view.policy.program_id


def _was_approved(policy: ProgramPolicy) -> bool:
    return policy.status == "approved" or (policy.status == "withdrawn" and policy.approval_id is not None)


class ScopeService:
    def __init__(self, session: Session) -> None:
        self._s = session
        self._repo = ScopeRepository(session)

    def _contract(self, contract_id: uuid.UUID) -> Contract:
        contract = ContractRepository(self._s).get(contract_id)
        if contract is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "contract not found")
        return contract

    def views(self, contract_id: uuid.UUID, program_id: uuid.UUID | None = None) -> list[PolicyView]:
        """Every version of every programme that ever named this exact address on this chain, oldest first."""
        contract = self._contract(contract_id)
        programs = self._repo.programs_naming(contract.chain_id, contract.address)
        policies = self._repo.policies([p for p in programs if program_id in (None, p)])
        ids = [p.id for p in policies]
        assets, checks = self._repo.assets(ids), self._repo.checks(ids)

        def names(asset: ProgramAsset) -> bool:
            return asset.chain_id == contract.chain_id and asset.address == contract.address

        return [
            PolicyView(
                policy,
                frozenset(a.in_scope for a in assets if a.policy_id == policy.id and names(a)),
                tuple(c for c in checks if c.policy_id == policy.id),
            )
            for policy in policies
        ]

    def preview(self, contract_id: uuid.UUID, program_id: uuid.UUID | None = None) -> ScopeAnswer:
        """What the gate would answer now. Not stored, so it authorizes nothing."""
        return decide(self.views(contract_id, program_id), datetime.now(UTC))

    def check(self, contract_id: uuid.UUID, stage: Stage, program_id: uuid.UUID | None = None) -> ScopeDecision:
        """Decide and store. No rule can change between reading and the end of the caller's transaction."""
        self._repo.freeze()
        now = datetime.now(UTC)
        answer = decide(self.views(contract_id, program_id), now)
        row = self._repo.add(
            ScopeDecision(
                contract_id=contract_id,
                stage=stage,
                result=answer.result,
                membership=answer.membership,
                reason=answer.reason,
                program_id=program_id,
                policy_ids=list(answer.policy_ids),
                decided_at=now,
            )
        )
        audit.record(
            self._s,
            actor_type="system",
            actor_id=None,
            action="scope.decided",
            object_type="scope_decision",
            object_id=str(row.id),
            details={
                "contract_id": str(contract_id),
                "stage": stage,
                "result": answer.result,
                "membership": answer.membership,
            },
        )
        return row
