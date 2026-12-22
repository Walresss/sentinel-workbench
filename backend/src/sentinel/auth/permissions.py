"""Permission matrix. Checked server-side on every route; the UI never decides."""

from __future__ import annotations

from enum import StrEnum


class Permission(StrEnum):
    READ = "read"  # chains, protocols, contracts, findings, jobs, reports, provider status
    JOB_CREATE = "job.create"
    JOB_CANCEL = "job.cancel"
    COMPLIANCE_READ = "compliance.read"
    COMPLIANCE_MANAGE = "compliance.manage"  # record reviews / plans / consents
    USERS_MANAGE = "users.manage"
    AUDIT_READ = "audit.read"
    SYSTEM_DETAILS = "system.details"  # detailed readiness / execution status
    CHAINS_MANAGE = "chains.manage"  # import chain metadata, enable/disable chains
    PROVIDERS_MANAGE = "providers.manage"  # sync provider config, run health checks
    CAMPAIGN_EDIT = "campaign.edit"  # create/edit/pause campaigns, request a run
    CAMPAIGN_APPROVE = "campaign.approve"  # approve/reject campaigns (separation of duties)
    DISCOVERY_SUBMIT = "discovery.submit"  # operator-supplied targets and protocols (D7)
    DISCOVERY_REVIEW = "discovery.review"  # confirm/reject discovery candidates
    CONTRACTS_MANAGE = "contracts.manage"  # register contracts, upload attested source, request retrieval/checks
    FINDINGS_TRIAGE = "findings.triage"  # status, assessment, notes, links, known issues, AI proposal decisions
    VALIDATION_REQUEST = "validation.request"  # request local tests of fixtures and authorized targets
    SCOPE_RECORD = "scope.record"  # write down programmes and versions of their rules, re-check and withdraw them
    SCOPE_APPROVE = "scope.approve"  # accept a version of programme rules (lead, never its author)
    REPORT_EDIT = "report.edit"  # draft, revise and export reports, note a submission made by hand
    REPORT_APPROVE = "report.approve"  # approve a report, permit a person to submit it (lead, never its author)
    FINDINGS_CONFIRM = "findings.confirm"  # confirm high/critical findings (lead)


_VIEWER = {Permission.READ, Permission.COMPLIANCE_READ}
_ANALYST = _VIEWER | {
    Permission.JOB_CREATE,
    Permission.JOB_CANCEL,
    Permission.CAMPAIGN_EDIT,
    Permission.DISCOVERY_SUBMIT,
    Permission.DISCOVERY_REVIEW,
    Permission.CONTRACTS_MANAGE,
    Permission.FINDINGS_TRIAGE,
    Permission.VALIDATION_REQUEST,
    Permission.SCOPE_RECORD,
    Permission.REPORT_EDIT,
}
_LEAD = _ANALYST | {
    Permission.AUDIT_READ,
    Permission.CAMPAIGN_APPROVE,
    Permission.FINDINGS_CONFIRM,
    Permission.SCOPE_APPROVE,
    Permission.REPORT_APPROVE,
}
_ADMIN = _LEAD | {
    Permission.COMPLIANCE_MANAGE,
    Permission.USERS_MANAGE,
    Permission.SYSTEM_DETAILS,
    Permission.CHAINS_MANAGE,
    Permission.PROVIDERS_MANAGE,
}

ROLE_PERMISSIONS: dict[str, frozenset[Permission]] = {
    "viewer": frozenset(_VIEWER),
    "analyst": frozenset(_ANALYST),
    "lead": frozenset(_LEAD),
    "admin": frozenset(_ADMIN),
}


def has_permission(role: str, permission: Permission) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, frozenset())
