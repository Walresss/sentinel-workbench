"""Policy gate in front of credential resolution.

A provider's credentials are resolved only after the policy engine has allowed the component for the requested
usage mode and purpose, so a blocked provider never even reads its secret.
"""

from __future__ import annotations

from pydantic import SecretStr

from sentinel.compliance.policy import PolicyEngine, Purpose, UsageMode
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.secrets import SecretProvider


def resolve_gated_secret(
    policy: PolicyEngine,
    secrets: SecretProvider,
    *,
    component_id: str,
    secret_ref: str,
    usage_mode: UsageMode,
    purpose: Purpose,
) -> SecretStr:
    policy.require(component_id, usage_mode, purpose)  # raises POLICY_BLOCKED before any secret lookup
    value = secrets.get(secret_ref)
    if value is None:
        raise SentinelError(ErrorClass.NOT_CONFIGURED, f"secret '{secret_ref}' is not configured")
    return value
