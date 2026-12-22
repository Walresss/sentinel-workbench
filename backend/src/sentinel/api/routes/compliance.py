"""/api/v1/compliance: registry view and review records (HTTP mapping only)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query

from sentinel.api.deps import DbDep, require
from sentinel.api.schemas import ComponentDetailOut, ComponentOut, ReviewIn, ReviewOut
from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal
from sentinel.compliance.service import ComplianceService

router = APIRouter(prefix="/api/v1/compliance", tags=["compliance"])
ReaderDep = Annotated[Principal, Depends(require(Permission.COMPLIANCE_READ))]
ManagerDep = Annotated[Principal, Depends(require(Permission.COMPLIANCE_MANAGE))]


@router.get("/components")
def list_components(
    _: ReaderDep,
    session: DbDep,
    status: Annotated[str | None, Query(max_length=40)] = None,
    kind: Annotated[str | None, Query(max_length=40)] = None,
) -> list[ComponentOut]:
    components = ComplianceService(session).list_components(status=status, kind=kind)
    return [ComponentOut.model_validate(c) for c in components]


@router.get("/components/{component_id}")
def get_component(component_id: str, _: ReaderDep, session: DbDep) -> ComponentDetailOut:
    detail = ComplianceService(session).get_component(component_id)
    return ComponentDetailOut(
        **ComponentOut.model_validate(detail.component).model_dump(),
        reviews=[ReviewOut.model_validate(r) for r in detail.reviews],
    )


@router.post("/components/{component_id}/reviews", status_code=201)
def record_review(component_id: str, body: ReviewIn, principal: ManagerDep, session: DbDep) -> ReviewOut:
    review = ComplianceService(session).record_review(component_id, recorded_by=principal.user_id, **body.model_dump())
    session.commit()
    return ReviewOut.model_validate(review)
