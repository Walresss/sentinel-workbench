"""/api/v1/campaigns: standing discovery campaigns with lead approval (HTTP mapping only)."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query

from sentinel.api.deps import DbDep, StateDep, require
from sentinel.api.discovery_schemas import CampaignDecision, CampaignOut, ReasonBody
from sentinel.api.schemas import JobOut
from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal
from sentinel.research.campaigns import CampaignPolicy, CampaignService

router = APIRouter(prefix="/api/v1/campaigns", tags=["campaigns"])
ReaderDep = Annotated[Principal, Depends(require(Permission.READ))]
EditorDep = Annotated[Principal, Depends(require(Permission.CAMPAIGN_EDIT))]
ApproverDep = Annotated[Principal, Depends(require(Permission.CAMPAIGN_APPROVE))]


@router.get("")
def list_campaigns(
    _: ReaderDep, session: DbDep, status: Annotated[str | None, Query(max_length=30)] = None
) -> list[CampaignOut]:
    return [CampaignOut.model_validate(c) for c in CampaignService(session).search(status=status)]


@router.post("", status_code=201)
def create_campaign(body: CampaignPolicy, principal: EditorDep, session: DbDep) -> CampaignOut:
    campaign = CampaignService(session).create(body, by=principal.user_id)
    session.commit()
    return CampaignOut.model_validate(campaign)


@router.get("/{campaign_id}")
def get_campaign(campaign_id: uuid.UUID, _: ReaderDep, session: DbDep) -> CampaignOut:
    return CampaignOut.model_validate(CampaignService(session).get(campaign_id))


@router.get("/{campaign_id}/jobs")
def campaign_jobs(campaign_id: uuid.UUID, _: ReaderDep, session: DbDep) -> list[JobOut]:
    service = CampaignService(session)
    service.get(campaign_id)
    return [JobOut.model_validate(j) for j in service.recent_jobs(campaign_id)]


@router.put("/{campaign_id}")
def update_campaign(campaign_id: uuid.UUID, body: CampaignPolicy, principal: EditorDep, session: DbDep) -> CampaignOut:
    campaign = CampaignService(session).update(campaign_id, body, by=principal.user_id)
    session.commit()
    return CampaignOut.model_validate(campaign)


@router.post("/{campaign_id}/submit")
def submit_for_approval(campaign_id: uuid.UUID, principal: EditorDep, session: DbDep) -> CampaignOut:
    campaign = CampaignService(session).submit_for_approval(campaign_id, by=principal.user_id)
    session.commit()
    return CampaignOut.model_validate(campaign)


@router.post("/{campaign_id}/approvals")
def decide_campaign(
    campaign_id: uuid.UUID, body: CampaignDecision, principal: ApproverDep, session: DbDep
) -> CampaignOut:
    campaign = CampaignService(session).decide(
        campaign_id, decision=body.decision, valid_until=body.valid_until, reason=body.reason, by=principal.user_id
    )
    session.commit()
    return CampaignOut.model_validate(campaign)


@router.post("/{campaign_id}/pause")
def pause_campaign(campaign_id: uuid.UUID, body: ReasonBody, principal: EditorDep, session: DbDep) -> CampaignOut:
    campaign = CampaignService(session).pause(campaign_id, by=principal.user_id, reason=body.reason)
    session.commit()
    return CampaignOut.model_validate(campaign)


@router.post("/{campaign_id}/resume")
def resume_campaign(campaign_id: uuid.UUID, principal: EditorDep, session: DbDep) -> CampaignOut:
    campaign = CampaignService(session).resume(campaign_id, by=principal.user_id)
    session.commit()
    return CampaignOut.model_validate(campaign)


@router.post("/{campaign_id}/runs", status_code=201)
def run_campaign_now(campaign_id: uuid.UUID, principal: EditorDep, state: StateDep, session: DbDep) -> JobOut:
    job = CampaignService(session).run_now(
        campaign_id, by=principal.user_id, queue_app=state.queue_app, sandbox=state.sandbox
    )
    session.commit()
    return JobOut.model_validate(job)
