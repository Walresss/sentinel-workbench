"""Compliance registry use cases: browse components and record reviews (references only, never credentials)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import date

from sqlalchemy.orm import Session

from sentinel.audit import service as audit
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.db.models import ComplianceComponent, ComplianceReview
from sentinel.db.repositories import ComplianceRepository


@dataclass(frozen=True)
class ComponentDetail:
    component: ComplianceComponent
    reviews: list[ComplianceReview]


class ComplianceService:
    def __init__(self, session: Session) -> None:
        self._s = session
        self._repo = ComplianceRepository(session)

    def list_components(self, *, status: str | None = None, kind: str | None = None) -> list[ComplianceComponent]:
        return self._repo.search(status=status, kind=kind)

    def get_component(self, component_id: str) -> ComponentDetail:
        component = self._repo.get(component_id)
        if component is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "component not found")
        return ComponentDetail(component, self._repo.reviews(component_id))

    def record_review(
        self,
        component_id: str,
        *,
        review_type: str,
        reference: str,
        scope_note: str,
        valid_from: date,
        valid_until: date | None,
        recorded_by: uuid.UUID,
    ) -> ComplianceReview:
        component = self._repo.get(component_id)
        if component is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "component not found")
        if valid_until is not None and valid_until < valid_from:
            raise SentinelError(ErrorClass.INVALID_INPUT, "valid_until is before valid_from")
        if component.commercial_status == "PROHIBITED":
            raise SentinelError(ErrorClass.CONFLICT, "PROHIBITED components cannot be unlocked by a review")
        review = self._repo.add_review(
            ComplianceReview(
                component_id=component_id,
                review_type=review_type,
                reference=reference,
                scope_note=scope_note,
                valid_from=valid_from,
                valid_until=valid_until,
                recorded_by=recorded_by,
            )
        )
        audit.record(
            self._s,
            actor_type="user",
            actor_id=recorded_by,
            action="compliance.review_recorded",
            object_type="compliance_component",
            object_id=component_id,
            details={"review_type": review_type, "review_id": str(review.id)},
        )
        return review
