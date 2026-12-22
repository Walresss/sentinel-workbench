"""Typed request/response schemas for /api/v1."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class _Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserOut(_Out):
    id: uuid.UUID
    username: str
    display_name: str
    role: str
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None


class PersonOut(_Out):
    id: uuid.UUID
    display_name: str
    role: str


class MeOut(BaseModel):
    user: UserOut
    permissions: list[str]


class LoginOut(BaseModel):
    user: UserOut
    csrf_token: str
    expires_at: datetime


class CreateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(pattern=r"^[a-z0-9_.-]{3,64}$")
    display_name: str = Field(min_length=1, max_length=120)
    role: Literal["viewer", "analyst", "lead", "admin"]
    password: str = Field(min_length=1, max_length=256)


class JobEventOut(_Out):
    id: int
    at: datetime
    attempt_no: int
    from_state: str | None
    to_state: str
    worker_id: str | None
    error_class: str | None
    reason: str
    duration_ms: int | None


class JobOut(_Out):
    id: uuid.UUID
    job_type: str
    idempotency_key: str
    state: str
    pool: str
    priority: int
    input: dict[str, Any]
    result: dict[str, Any] | None
    error_class: str | None
    error_message: str | None
    blocked_reason: str | None
    attempt_count: int
    max_attempts: int
    next_attempt_at: datetime | None
    timeout_seconds: int
    requested_by: uuid.UUID | None
    campaign_id: uuid.UUID | None = None
    parent_job_id: uuid.UUID | None = None
    correlation_id: str | None
    usage_mode: str
    created_at: datetime
    queued_at: datetime | None
    started_at: datetime | None
    finished_at: datetime | None
    updated_at: datetime


class JobDetailOut(JobOut):
    events: list[JobEventOut]


class Page[T](BaseModel):
    items: list[T]
    next_cursor: str | None


class ComponentOut(_Out):
    id: str
    kind: str
    name: str
    licence_spdx: str | None
    commercial_status: str
    evaluation_allowed: bool
    personal_status: str | None  # ADR-036: under personal non-commercial terms (None = same as commercial)
    personal_obligations: dict[str, Any]
    purposes: dict[str, Any]
    obligations: dict[str, Any]
    upstream_url: str | None
    terms_url: str | None
    checked_at: date | None
    registry_revision: str


class ReviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    review_type: Literal[
        "legal_review",
        "paid_plan",
        "written_consent",
        "licence_purchase",
        "operator_acknowledgement",
        "data_processing_agreement",
    ]
    reference: str = Field(
        min_length=1, max_length=200, description="plan id, contract no., memo id - never a credential"
    )
    scope_note: str = Field(default="", max_length=1000)
    valid_from: date
    valid_until: date | None = None


class ReviewOut(_Out):
    id: uuid.UUID
    component_id: str
    review_type: str
    reference: str
    scope_note: str
    valid_from: date
    valid_until: date | None
    recorded_by: uuid.UUID
    created_at: datetime


class ComponentDetailOut(ComponentOut):
    reviews: list[ReviewOut]


class AuditEventOut(_Out):
    id: int
    event_id: uuid.UUID
    occurred_at: datetime
    actor_type: str
    actor_id: uuid.UUID | None
    action: str
    object_type: str
    object_id: str | None
    correlation_id: str | None
    details: dict[str, Any]


class ToolRunCount(BaseModel):
    tool: str
    status: str
    runs: int


class OverviewOut(_Out):
    """Stored rows, counted now. A group without rows is missing, not estimated."""

    generated_at: datetime
    workers: int
    worker_window_seconds: int
    totals: dict[str, int]
    jobs_by_state: dict[str, int]
    findings_by_status: dict[str, int]
    findings_by_severity: dict[str, int]
    findings_by_validation: dict[str, int]
    contracts_by_source: dict[str, int]
    tool_runs: list[ToolRunCount]
    validation_by_result: dict[str, int]
    reports_by_status: dict[str, int]
    campaigns_by_status: dict[str, int]
    programs_by_attention: dict[str, int]
    latest: dict[str, datetime | None]


class EngineOut(BaseModel):
    id: str
    name: str
    component_id: str
    execution: str
    status: str
    detail: str
    on_host_path: bool | None


class ExecutionOut(BaseModel):
    tier: str
    sandbox_runtime: str
    isolated_execution_available: bool
    reason: str
    engines: list[EngineOut]
    platform: dict[str, Any] | None = None
