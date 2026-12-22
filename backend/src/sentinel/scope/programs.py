"""Disclosure programmes and the versions of their rules (ADR-042).

Sentinel never downloads programme pages: several platforms forbid automated access, and a person has to understand the
rules anyway. Somebody opens the official source, writes the facts down in their own words with the address of the page
and the time, and a lead who did not write them compares and approves. Amounts, payouts, response times and chances of
acceptance are not part of the model.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator
from sqlalchemy.orm import Session

from sentinel.audit import service as audit
from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal, require_user
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import parse_address, to_checksum
from sentinel.db.models import Approval, BountyProgram, PolicyCheck, ProgramAsset, ProgramPolicy
from sentinel.db.repositories import ChainRepository, ScopeRepository
from sentinel.scope.gate import MAX_CHECK_AGE, PolicyView

MAX_VALIDITY = timedelta(days=90)
MAX_AGE_AT_RECORDING = timedelta(days=7)
_NO_NUL = r"^[^\x00]*$"
Line = Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=300, pattern=_NO_NUL)]
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=4000, pattern=_NO_NUL)]
Note = Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000, pattern=_NO_NUL)]
Testing = Literal["permitted", "forbidden", "not_stated"]
# Rewards are published by the programme and change; a stored copy would be a promise nobody made.
AMOUNT = re.compile(
    r"[$€£]\s?\d|\b\d[\d,.]*\s?(?:k|m|million|thousand)?\s?(?:USD[CT]?|EUR|GBP|ETH|DAI|dollars?|euros?)\b",
    re.IGNORECASE,
)


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProgramIn(_In):
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    name: Line
    operator: Line
    platform: Literal["self_hosted", "cantina", "immunefi", "hackerone", "other"]


class AssetIn(_In):
    type: Literal["contract_address", "repository", "domain", "other"]
    in_scope: bool
    label: Line  # as the programme names it
    chain_id: int | None = Field(default=None, gt=0)
    address: str | None = None
    identifier: Line | None = None
    source_note: Text  # where the official source says this

    @field_validator("address")
    @classmethod
    def _address(cls, value: str | None) -> str | None:
        return to_checksum(parse_address(value)) if value is not None else None

    @model_validator(mode="after")
    def _shape(self) -> AssetIn:
        if (self.type == "contract_address") != (self.chain_id is not None and self.address is not None):
            raise ValueError("chain_id and address are required for contract_address and only for it")
        if (self.chain_id is None) != (self.address is None) or (self.address is None) == (self.identifier is None):
            raise ValueError("give either chain_id with address, or identifier")
        return self


class SeverityRule(_In):
    level: Line
    criteria: Text


class PolicyIn(_In):
    """What the official page says. ``not_stated`` is an answer; nothing is guessed."""

    source_url: str = Field(max_length=2000, pattern=r"^https://[^\s\x00]+$")
    source_version: Line | None = None  # version or date printed on the page; null if it prints none
    checked_at: AwareDatetime
    valid_until: AwareDatetime
    program_status: Literal["active", "paused", "closed", "not_stated"]
    summary: Text
    accepted_classes: list[Line] = Field(max_length=60)
    excluded_classes: list[Line] = Field(max_length=60)
    local_testing: Testing
    fork_testing: Testing
    testnet_testing: Testing
    mainnet_testing: Testing
    testing_notes: Note = ""
    severity_rules: list[SeverityRule] = Field(max_length=10)
    severity_notes: Note = ""
    disclosure_channel: Text
    disclosure_rules: Text
    notes: Note = ""
    assets: list[AssetIn] = Field(min_length=1, max_length=500)

    @field_validator("source_url")
    @classmethod
    def _plain_url(cls, value: str) -> str:
        parts = urlsplit(value)
        if not parts.hostname or parts.username or parts.password:
            raise ValueError("the source must be a plain https address without credentials")
        return value

    @model_validator(mode="after")
    def _facts_only(self) -> PolicyIn:
        if found := AMOUNT.search(json.dumps(self.content(), ensure_ascii=False)):
            raise ValueError(f"reward amounts are not recorded ({found.group()[:30]!r}); refer to the official page")
        seen = [(a.type, a.in_scope, a.chain_id, a.address or a.identifier) for a in self.assets]
        if len(set(seen)) != len(seen):
            raise ValueError("an asset is listed twice")
        return self

    def content(self) -> dict[str, Any]:
        """Rules and assets without the dates of reading, in a stable order."""
        data = self.model_dump(mode="json", exclude={"checked_at", "valid_until"})
        data["assets"].sort(key=lambda a: json.dumps(a, sort_keys=True))
        return data

    def sha256(self) -> bytes:
        return hashlib.sha256(json.dumps(self.content(), sort_keys=True, ensure_ascii=False).encode()).digest()


@dataclass(frozen=True)
class PolicyDetail:
    policy: ProgramPolicy
    assets: list[ProgramAsset]
    checks: list[PolicyCheck]
    changes: list[str]  # compared with the version before

    def _view(self) -> PolicyView:
        return PolicyView(self.policy, frozenset(), tuple(self.checks))

    @property
    def last_checked(self) -> datetime:
        return self._view().last_checked

    @property
    def check_due(self) -> datetime:
        return min(self.last_checked + MAX_CHECK_AGE, self.policy.valid_until)

    def stale(self, now: datetime | None = None) -> str | None:
        """The same question that the gate asks."""
        return self._view().stale(now or datetime.now(UTC))


@dataclass(frozen=True)
class ProgramState:
    """What somebody has to do about a programme. It explains; only the gate decides."""

    current: PolicyDetail | None  # the newest version that was not rejected or withdrawn
    attention: tuple[str, ...]


@dataclass(frozen=True)
class ProgramDetail:
    program: BountyProgram
    policies: list[PolicyDetail]  # newest first

    def state(self, now: datetime | None = None) -> ProgramState:
        current = next((p for p in self.policies if p.policy.status in ("pending", "approved")), None)
        if current is None:
            return ProgramState(None, ("NO_RULES",))
        attention = []
        if current.policy.status == "pending":
            attention.append("PENDING_REVIEW")
        if current.stale(now) is not None:
            attention.append("STALE")
        if current.policy.program_status != "active":
            attention.append("NOT_ACTIVE")
        return ProgramState(current, tuple(attention) or ("CURRENT",))


_COMPARED = (
    "source_url", "source_version", "program_status", "summary", "accepted_classes", "excluded_classes",
    "local_testing", "fork_testing", "testnet_testing", "mainnet_testing", "testing_notes", "severity_rules",
    "severity_notes", "disclosure_channel", "disclosure_rules", "notes",
)  # fmt: skip


def asset_name(asset: ProgramAsset) -> str:
    place = f"{asset.chain_id}:{to_checksum(asset.address)}" if asset.address else asset.identifier
    return f"{asset.label} ({place}) {'eligible' if asset.in_scope else 'excluded'}"


def _changes(old: PolicyDetail | None, policy: ProgramPolicy, assets: list[ProgramAsset]) -> list[str]:
    if old is None:
        return []
    changed = [f"changed: {name}" for name in _COMPARED if getattr(old.policy, name) != getattr(policy, name)]
    before, after = {asset_name(a) for a in old.assets}, {asset_name(a) for a in assets}
    return changed + [f"removed: {a}" for a in sorted(before - after)] + [f"added: {a}" for a in sorted(after - before)]


class ProgramService:
    def __init__(self, session: Session) -> None:
        self._s = session
        self._repo = ScopeRepository(session)

    # --- read models ----------------------------------------------------------------------------------------------
    def programs(self) -> list[ProgramDetail]:
        return self._details(self._repo.programs())

    def get(self, program_id: uuid.UUID) -> ProgramDetail:
        return self._details([self._program(program_id)])[0]

    def _program(self, program_id: uuid.UUID, *, lock: bool = False) -> BountyProgram:
        program = self._repo.program(program_id, lock=lock)
        if program is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "programme not found")
        return program

    def _details(self, programs: list[BountyProgram]) -> list[ProgramDetail]:
        policies = self._repo.policies([p.id for p in programs])
        ids = [p.id for p in policies]
        assets, checks = self._repo.assets(ids), self._repo.checks(ids)
        result = []
        for program in programs:
            history: list[PolicyDetail] = []
            for policy in (p for p in policies if p.program_id == program.id):
                own = [a for a in assets if a.policy_id == policy.id]
                again = [c for c in checks if c.policy_id == policy.id]
                history.append(
                    PolicyDetail(policy, own, again, _changes(history[-1] if history else None, policy, own))
                )
            result.append(ProgramDetail(program, history[::-1]))
        return result

    # --- records --------------------------------------------------------------------------------------------------
    def create(self, body: ProgramIn, *, principal: Principal) -> BountyProgram:
        by = require_user(self._s, principal, Permission.SCOPE_RECORD)
        if self._repo.program_by_slug(body.slug) is not None:
            raise SentinelError(ErrorClass.CONFLICT, "a programme with this slug exists; add a version to it")
        program = self._repo.add(BountyProgram(**body.model_dump(), created_by=by))
        self._audit(by, "program.created", "bounty_program", program.id, {"slug": program.slug})
        return program

    def add_policy(
        self, program_id: uuid.UUID, body: PolicyIn, *, principal: Principal, origin: str = "operator"
    ) -> ProgramPolicy:
        """Store what was read as the next version. It permits nothing until a lead other than the author approves."""
        by = require_user(self._s, principal, Permission.SCOPE_RECORD)
        self._program(program_id, lock=True)
        now = datetime.now(UTC)
        if not now - MAX_AGE_AT_RECORDING <= body.checked_at <= now:
            raise _invalid(
                "checked_at must be when the official source was read: not in the future, at most"
                f" {MAX_AGE_AT_RECORDING.days} days ago"
            )
        if not now < body.valid_until <= body.checked_at + MAX_VALIDITY:
            raise _invalid(f"valid_until must be in the future and within {MAX_VALIDITY.days} days of checked_at")
        chains = ChainRepository(self._s)
        for chain_id in sorted({a.chain_id for a in body.assets if a.chain_id is not None}):
            if chains.get(chain_id) is None:
                raise _invalid(f"chain {chain_id} is not in the chain registry")
        versions = self._repo.policies([program_id])
        fields = body.model_dump(exclude={"assets"})
        policy = self._repo.add(
            ProgramPolicy(
                program_id=program_id,
                version=versions[-1].version + 1 if versions else 1,
                **fields,
                origin=origin,
                content_sha256=body.sha256(),
                status="pending",
                created_by=by,
            )
        )
        for asset in body.assets:
            self._repo.add(
                ProgramAsset(
                    policy_id=policy.id,
                    asset_type=asset.type,
                    in_scope=asset.in_scope,
                    label=asset.label,
                    chain_id=asset.chain_id,
                    address=bytes(parse_address(asset.address)) if asset.address else None,
                    identifier=asset.identifier,
                    source_note=asset.source_note,
                )
            )
        details = {"program_id": str(program_id), "version": policy.version, "sha256": policy.content_sha256.hex()}
        self._audit(by, "scope.recorded", "program_policy", policy.id, {**details, "origin": origin})
        return policy

    def decide_policy(
        self, policy_id: uuid.UUID, decision: Literal["approved", "rejected"], reason: str, *, principal: Principal
    ) -> ProgramPolicy:
        by = require_user(self._s, principal, Permission.SCOPE_APPROVE)
        policy = self._open(policy_id)
        if policy.status != "pending":
            raise SentinelError(ErrorClass.CONFLICT, f"this version is already {policy.status}")
        if policy.created_by == by:
            raise SentinelError(ErrorClass.PERMISSION_DENIED, "separation of duties: the author cannot decide")
        if decision == "approved" and policy.valid_until <= datetime.now(UTC):
            raise SentinelError(ErrorClass.CONFLICT, "this version has expired; read and record the current rules")
        approval = self._repo.add(
            Approval(
                subject_type="program_policy",
                subject_id=policy.id,
                decision=decision,
                approver_id=by,
                reason=reason,
                valid_until=policy.valid_until if decision == "approved" else None,
            )
        )
        policy.status, policy.approval_id = decision, approval.id
        self._audit(by, f"scope.{decision}", "program_policy", policy.id, {"approval_id": str(approval.id)})
        return policy

    def withdraw(self, policy_id: uuid.UUID, reason: str, *, principal: Principal) -> ProgramPolicy:
        """Anyone who may record can take a permission back. Taking back an exclusion needs a lead who is not its
        author. Versions that an approved one had replaced do not come back (see ``gate.decide``)."""
        by = require_user(self._s, principal, Permission.SCOPE_RECORD)
        policy = self._open(policy_id)
        if policy.status not in ("pending", "approved"):
            raise SentinelError(ErrorClass.CONFLICT, f"this version is already {policy.status}")
        if self._excludes(policy):
            require_user(self._s, principal, Permission.SCOPE_APPROVE)
            if policy.created_by == by:
                raise SentinelError(ErrorClass.PERMISSION_DENIED, "separation of duties: another lead must withdraw it")
        policy.status, policy.withdrawn_by, policy.withdrawn_reason = "withdrawn", by, reason
        self._audit(by, "scope.withdrawn", "program_policy", policy.id, {"version": policy.version})
        return policy

    def add_check(
        self, policy_id: uuid.UUID, outcome: str, checked_at: datetime, note: str, *, principal: Principal
    ) -> PolicyCheck:
        """The official source was opened again. ``changed`` ends the version; a new one has to be recorded."""
        by = require_user(self._s, principal, Permission.SCOPE_RECORD)
        policy = self._open(policy_id)
        if policy.status not in ("pending", "approved"):
            raise SentinelError(ErrorClass.CONFLICT, f"this version is {policy.status}")
        now = datetime.now(UTC)
        if not max(policy.checked_at, now - timedelta(days=1)) <= checked_at <= now:
            raise _invalid("checked_at must be within the last day, not in the future and not before the first reading")
        row = self._repo.add(
            PolicyCheck(policy_id=policy.id, outcome=outcome, checked_at=checked_at, note=note, checked_by=by)
        )
        self._audit(by, "scope.rechecked", "program_policy", policy.id, {"outcome": outcome})
        return row

    def _excludes(self, policy: ProgramPolicy) -> bool:
        return any(not a.in_scope and a.address is not None for a in self._repo.assets([policy.id]))

    def _open(self, policy_id: uuid.UUID) -> ProgramPolicy:
        policy = self._repo.policy(policy_id, lock=True)
        if policy is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "programme rules not found")
        return policy

    def _audit(self, by: uuid.UUID, action: str, kind: str, object_id: uuid.UUID, details: dict[str, Any]) -> None:
        audit.record(
            self._s, actor_type="user", actor_id=by, action=action, object_type=kind, object_id=str(object_id),
            details=details,
        )  # fmt: skip


def _invalid(message: str) -> SentinelError:
    return SentinelError(ErrorClass.INVALID_INPUT, message)
