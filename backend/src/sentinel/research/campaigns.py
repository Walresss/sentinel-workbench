"""Discovery campaigns.

A campaign is a human-approved, expiring standing policy: which chains, discovery methods, providers, sources,
block ranges, budgets and cadence. Once a lead approves it, the scheduler runs cycles on its cadence without any
per-target selection, until it is paused, edited (which returns it to ``pending_approval``) or expires.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from procrastinate import App
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy.orm import Session

from sentinel.audit import service as audit
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import Approval, Campaign
from sentinel.db.repositories import CampaignRepository, ChainRepository, ProviderRepository
from sentinel.jobs.service import JobService
from sentinel.sandbox import SandboxRunner

DiscoveryMethod = Literal["seed", "registry", "factory", "deployment"]
ONCHAIN_METHODS = frozenset({"registry", "factory", "deployment"})
MAX_APPROVAL_DAYS = 90
CYCLE_JOB = "campaign.cycle"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ChainRange(_Strict):
    start_block: int | None = Field(default=None, ge=0)  # first block to index; None = finalized - lookback
    lookback_blocks: int = Field(default=5000, ge=1, le=1_000_000)
    max_blocks_per_run: int = Field(default=2000, ge=1, le=100_000)


class CampaignBudgets(_Strict):
    max_jobs_per_day: int = Field(default=100, ge=1, le=10_000)
    max_provider_calls_per_run: int = Field(default=2000, ge=10, le=100_000)
    max_code_checks_per_run: int = Field(default=50, ge=0, le=1000)


class CampaignSources(_Strict):
    protocols: list[str] | None = Field(default=None, max_length=200)  # None = every seeded protocol

    @field_validator("protocols")
    @classmethod
    def _slugs(cls, value: list[str] | None) -> list[str] | None:
        import re

        if value is not None and not all(re.fullmatch(r"[a-z0-9][a-z0-9-]{1,62}", v) for v in value):
            raise ValueError("protocol slugs must be lowercase a-z, 0-9 and '-'")
        return value


class CampaignPolicy(_Strict):
    name: str = Field(min_length=3, max_length=120)
    description: str = Field(default="", max_length=2000)
    usage_mode: Literal["commercial", "evaluation"] = "commercial"
    chains: list[int] = Field(min_length=1, max_length=20)
    discovery_methods: list[DiscoveryMethod] = Field(min_length=1, max_length=4)
    provider_allowlist: list[str] = Field(default_factory=list, max_length=20)
    sources: CampaignSources = Field(default_factory=CampaignSources)
    block_ranges: dict[str, ChainRange] = Field(default_factory=dict)
    budgets: CampaignBudgets = Field(default_factory=CampaignBudgets)
    cadence_minutes: int = Field(default=60, ge=5, le=10080)

    @model_validator(mode="after")
    def _consistent(self) -> CampaignPolicy:
        if len(set(self.chains)) != len(self.chains) or len(set(self.discovery_methods)) != len(self.discovery_methods):
            raise ValueError("chains and discovery_methods must not contain duplicates")
        unknown = set(self.block_ranges) - {str(c) for c in self.chains}
        if unknown:
            raise ValueError(f"block_ranges for chains outside the campaign: {sorted(unknown)}")
        return self

    def range_for(self, chain_id: int) -> ChainRange:
        return self.block_ranges.get(str(chain_id), ChainRange())


def policy_of(campaign: Campaign) -> CampaignPolicy:
    return CampaignPolicy(
        name=campaign.name,
        description=campaign.description,
        usage_mode=campaign.usage_mode,
        chains=list(campaign.chains),
        discovery_methods=list(campaign.discovery_methods),
        provider_allowlist=list(campaign.provider_allowlist),
        sources=CampaignSources.model_validate(campaign.sources or {}),
        block_ranges={k: ChainRange.model_validate(v) for k, v in (campaign.block_ranges or {}).items()},
        budgets=CampaignBudgets.model_validate(campaign.budgets or {}),
        cadence_minutes=campaign.cadence_minutes,
    )


def ensure_runnable(campaign: Campaign | None, now: datetime) -> Campaign:
    if campaign is None:
        raise SentinelError(ErrorClass.NOT_FOUND, "campaign not found")
    if campaign.status != "active" or campaign.approval_id is None:
        raise SentinelError(
            ErrorClass.POLICY_BLOCKED, f"campaign is {campaign.status}, not an approved active campaign"
        )
    if campaign.expires_at is None or campaign.expires_at <= now:
        raise SentinelError(ErrorClass.POLICY_BLOCKED, "campaign approval has expired")
    return campaign


@dataclass
class TickReport:
    expired: list[str] = field(default_factory=list)
    submitted: list[str] = field(default_factory=list)
    budget_blocked: list[str] = field(default_factory=list)


class CampaignService:
    def __init__(self, session: Session) -> None:
        self._s = session
        self._repo = CampaignRepository(session)

    def _validate_refs(self, policy: CampaignPolicy) -> None:
        chains = ChainRepository(self._s)
        missing = [c for c in policy.chains if chains.get(c) is None]
        if missing:
            raise SentinelError(ErrorClass.INVALID_INPUT, f"chains not in the chain registry: {missing}")
        providers = ProviderRepository(self._s)
        for provider_id in policy.provider_allowlist:
            row = providers.get(provider_id)
            if row is None:
                raise SentinelError(ErrorClass.INVALID_INPUT, f"unknown provider {provider_id!r}")
            if row.chain_id not in policy.chains or "onchain_logs" not in row.capabilities:
                raise SentinelError(
                    ErrorClass.INVALID_INPUT, f"provider {provider_id!r} is not an on-chain provider for these chains"
                )

    @staticmethod
    def _columns(policy: CampaignPolicy) -> dict[str, Any]:
        data = policy.model_dump(mode="json")
        return {
            "name": data["name"],
            "description": data["description"],
            "usage_mode": data["usage_mode"],
            "chains": data["chains"],
            "discovery_methods": data["discovery_methods"],
            "provider_allowlist": data["provider_allowlist"],
            "sources": data["sources"],
            "block_ranges": data["block_ranges"],
            "budgets": data["budgets"],
            "cadence_minutes": data["cadence_minutes"],
        }

    def get(self, campaign_id: uuid.UUID) -> Campaign:
        campaign = self._repo.get(campaign_id)
        if campaign is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "campaign not found")
        return campaign

    def search(self, *, status: str | None = None) -> list[Campaign]:
        return self._repo.search(status=status)

    def recent_jobs(self, campaign_id: uuid.UUID) -> list[Any]:
        return self._repo.recent_jobs(campaign_id)

    def create(self, policy: CampaignPolicy, *, by: uuid.UUID) -> Campaign:
        self._validate_refs(policy)
        campaign = self._repo.add(Campaign(id=uuid.uuid4(), status="pending_approval", created_by=by,
                                           **self._columns(policy)))  # fmt: skip
        audit.record(
            self._s,
            actor_type="user",
            actor_id=by,
            action="campaign.created",
            object_type="campaign",
            object_id=str(campaign.id),
            details={"name": policy.name, "usage_mode": policy.usage_mode},
        )
        return campaign

    def update(self, campaign_id: uuid.UUID, policy: CampaignPolicy, *, by: uuid.UUID) -> Campaign:
        campaign = self._lock(campaign_id)
        if campaign.status == "retired":
            raise SentinelError(ErrorClass.CONFLICT, "a retired campaign cannot be edited")
        self._validate_refs(policy)
        columns = self._columns(policy)
        if any(getattr(campaign, k) != v for k, v in columns.items()):
            for k, v in columns.items():
                setattr(campaign, k, v)
            campaign.policy_revision += 1
            campaign.status = "pending_approval"  # any policy edit needs a fresh approval
            campaign.approval_id = None
            campaign.expires_at = None
            campaign.next_run_at = None
            campaign.updated_at = datetime.now(UTC)
            audit.record(self._s, actor_type="user", actor_id=by, action="campaign.updated", object_type="campaign",
                         object_id=str(campaign_id), details={"policy_revision": campaign.policy_revision})  # fmt: skip
        return campaign

    def decide(
        self, campaign_id: uuid.UUID, *, decision: str, valid_until: datetime | None, reason: str, by: uuid.UUID
    ) -> Campaign:
        campaign = self._lock(campaign_id)
        if campaign.status != "pending_approval":
            raise SentinelError(
                ErrorClass.CONFLICT, f"campaign is {campaign.status}; only pending campaigns are decided"
            )
        if campaign.created_by == by:
            raise SentinelError(ErrorClass.PERMISSION_DENIED, "separation of duties: the creator cannot approve")
        now = datetime.now(UTC)
        if decision == "approved":
            if valid_until is None or valid_until <= now or valid_until > now + timedelta(days=MAX_APPROVAL_DAYS):
                raise SentinelError(
                    ErrorClass.INVALID_INPUT, f"valid_until must be in the future and within {MAX_APPROVAL_DAYS} days"
                )
        elif decision != "rejected":
            raise SentinelError(ErrorClass.INVALID_INPUT, "decision must be approved or rejected")
        approval = self._repo.add_approval(
            Approval(subject_type="campaign", subject_id=campaign.id, decision=decision, approver_id=by,
                     reason=reason, valid_until=valid_until if decision == "approved" else None)
        )  # fmt: skip
        if decision == "approved":
            campaign.status, campaign.approval_id = "active", approval.id
            campaign.expires_at, campaign.next_run_at = valid_until, now
        else:
            campaign.status = "draft"
        campaign.updated_at = now
        audit.record(self._s, actor_type="user", actor_id=by, action=f"campaign.{decision}", object_type="campaign",
                     object_id=str(campaign_id),
                     details={"approval_id": str(approval.id), "policy_revision": campaign.policy_revision,
                              "valid_until": valid_until.isoformat() if valid_until else None})  # fmt: skip
        return campaign

    def submit_for_approval(self, campaign_id: uuid.UUID, *, by: uuid.UUID) -> Campaign:
        campaign = self._lock(campaign_id)
        if campaign.status not in ("draft", "expired"):
            raise SentinelError(ErrorClass.CONFLICT, f"campaign is {campaign.status}")
        campaign.status, campaign.updated_at = "pending_approval", datetime.now(UTC)
        audit.record(self._s, actor_type="user", actor_id=by, action="campaign.submitted", object_type="campaign",
                     object_id=str(campaign_id))  # fmt: skip
        return campaign

    def pause(self, campaign_id: uuid.UUID, *, by: uuid.UUID, reason: str) -> Campaign:
        campaign = self._lock(campaign_id)
        if campaign.status != "active":
            raise SentinelError(ErrorClass.CONFLICT, f"campaign is {campaign.status}")
        campaign.status, campaign.updated_at = "paused", datetime.now(UTC)
        audit.record(self._s, actor_type="user", actor_id=by, action="campaign.paused", object_type="campaign",
                     object_id=str(campaign_id), details={"reason": reason[:500]})  # fmt: skip
        return campaign

    def resume(self, campaign_id: uuid.UUID, *, by: uuid.UUID) -> Campaign:
        campaign = self._lock(campaign_id)
        if campaign.status != "paused":
            raise SentinelError(ErrorClass.CONFLICT, f"campaign is {campaign.status}")
        now = datetime.now(UTC)
        if campaign.expires_at is None or campaign.expires_at <= now:
            campaign.status = "expired"
        else:
            campaign.status, campaign.next_run_at = "active", now
        campaign.updated_at = now
        audit.record(self._s, actor_type="user", actor_id=by, action="campaign.resumed", object_type="campaign",
                     object_id=str(campaign_id), details={"status": campaign.status})  # fmt: skip
        return campaign

    def _lock(self, campaign_id: uuid.UUID) -> Campaign:
        campaign = self._repo.get_for_update(campaign_id)
        if campaign is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "campaign not found")
        return campaign

    def _check_budget(self, campaign: Campaign, now: datetime) -> None:
        limit = policy_of(campaign).budgets.max_jobs_per_day
        used = self._repo.jobs_since(campaign.id, now - timedelta(days=1))
        if used >= limit:
            raise SentinelError(ErrorClass.BUDGET_EXHAUSTED, f"campaign job budget used ({used}/{limit} in 24 h)")

    def submit_cycle(
        self,
        campaign: Campaign,
        *,
        queue_app: App,
        sandbox: SandboxRunner,
        requested_by: uuid.UUID | None,
        now: datetime,
        key_suffix: str,
    ) -> Any:
        ensure_runnable(campaign, now)
        self._check_budget(campaign, now)
        result = JobService(self._s, queue_app=queue_app, sandbox=sandbox).submit(
            job_type=CYCLE_JOB,
            idempotency_key=f"campaign:{campaign.id}:{key_suffix}",
            payload={"campaign_id": str(campaign.id)},
            requested_by=requested_by,
            correlation_id=None,
            usage_mode=campaign.usage_mode,  # type: ignore[arg-type]
            actor_type="user" if requested_by else "system",
            campaign_id=campaign.id,
        )
        campaign.last_run_at = now
        return result.job

    def run_now(self, campaign_id: uuid.UUID, *, by: uuid.UUID, queue_app: App, sandbox: SandboxRunner) -> Any:
        campaign = self._lock(campaign_id)
        now = datetime.now(UTC)
        return self.submit_cycle(campaign, queue_app=queue_app, sandbox=sandbox, requested_by=by, now=now,
                                 key_suffix=f"manual:{uuid.uuid4().hex}")  # fmt: skip

    def tick(self, *, queue_app: App, sandbox: SandboxRunner, now: datetime | None = None) -> TickReport:
        """Scheduler step (every minute): expire lapsed approvals, submit due cycles within budget."""
        now = now or datetime.now(UTC)
        report = TickReport()
        for campaign in self._repo.lock_expired(now):
            campaign.status, campaign.next_run_at, campaign.updated_at = "expired", None, now
            report.expired.append(str(campaign.id))
            audit.record(self._s, actor_type="system", actor_id=None, action="campaign.expired",
                         object_type="campaign", object_id=str(campaign.id))  # fmt: skip
        for campaign in self._repo.lock_due(now, limit=50):
            slot = campaign.next_run_at or now
            try:
                self.submit_cycle(campaign, queue_app=queue_app, sandbox=sandbox, requested_by=None, now=now,
                                  key_suffix=f"scheduled:{int(slot.timestamp())}")  # fmt: skip
                report.submitted.append(str(campaign.id))
            except SentinelError as exc:
                if exc.error_class is not ErrorClass.BUDGET_EXHAUSTED:
                    raise
                report.budget_blocked.append(str(campaign.id))
            campaign.next_run_at = now + timedelta(minutes=campaign.cadence_minutes)
        return report
