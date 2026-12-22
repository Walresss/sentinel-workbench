"""/api/v1/chains and /api/v1/providers: chain registry and provider status (HTTP mapping only).

Statuses are computed on every request from the policy engine, provider config, secret presence and circuit state,
so they always reflect what discovery can really do right now.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response

from sentinel.api.deps import DbDep, StateDep, require
from sentinel.api.discovery_schemas import (
    ChainDetailOut,
    ChainImportOut,
    ChainOut,
    ChainPatch,
    CursorOut,
    ProviderSettingOut,
    ProviderStateOut,
    ProviderSyncOut,
    SecretIn,
)
from sentinel.api.schemas import JobOut
from sentinel.auth.permissions import Permission
from sentinel.auth.service import Principal
from sentinel.chains.service import ChainService, ChainView
from sentinel.core.ids import uuid7
from sentinel.core.logging import correlation_id_var
from sentinel.discovery.confidence import load_rules
from sentinel.discovery.service import DiscoveryService
from sentinel.jobs.service import JobService
from sentinel.providers.catalog import load_provider_catalog, sync_providers
from sentinel.providers.settings import ProviderSettingsService
from sentinel.providers.status import ProviderStatusService

router = APIRouter(prefix="/api/v1/chains", tags=["chains"])
providers_router = APIRouter(prefix="/api/v1/providers", tags=["providers"])
ReaderDep = Annotated[Principal, Depends(require(Permission.READ))]
ChainsAdminDep = Annotated[Principal, Depends(require(Permission.CHAINS_MANAGE))]
ProvidersAdminDep = Annotated[Principal, Depends(require(Permission.PROVIDERS_MANAGE))]


def _detail(view: ChainView) -> ChainDetailOut:
    return ChainDetailOut(
        chain=ChainOut.model_validate(view.chain),
        data_availability=view.data_availability,
        onchain_access=view.onchain_access,
        discovery_status=view.discovery_status,
        last_indexed_at=view.last_indexed_at,
        providers=[ProviderStateOut(**s.__dict__) for s in view.providers],
        cursors=[CursorOut.model_validate(c) for c in view.cursors],
    )


@router.get("")
def list_chains(
    _: ReaderDep,
    state: StateDep,
    session: DbDep,
    enabled: bool | None = None,
    testnet: bool | None = None,
) -> list[ChainDetailOut]:
    service = ChainService(session)
    return [
        _detail(service.describe(chain, state.secrets, state.settings.usage_mode))
        for chain in service.search(enabled=enabled, testnet=testnet)
    ]


@router.get("/{chain_id}")
def get_chain(chain_id: int, _: ReaderDep, state: StateDep, session: DbDep) -> ChainDetailOut:
    service = ChainService(session)
    return _detail(service.describe(service.get(chain_id), state.secrets, state.settings.usage_mode))


@router.patch("/{chain_id}")
def patch_chain(
    chain_id: int, body: ChainPatch, principal: ChainsAdminDep, state: StateDep, session: DbDep
) -> ChainOut:
    chain = ChainService(session).set_enabled(chain_id, body.enabled, by=principal.user_id, reason=body.reason)
    DiscoveryService(session, load_rules(state.settings.confidence_rules_path)).refresh_eligibility(chain_id)
    session.commit()
    return ChainOut.model_validate(chain)


@router.post("/import")
def import_chains(principal: ChainsAdminDep, state: StateDep, session: DbDep) -> ChainImportOut:
    report = ChainService(session).import_chains(
        state.settings.chain_data_dir,
        state.settings.chains_enabled_path,
        usage_mode=state.settings.usage_mode,
        actor_id=principal.user_id,
    )
    session.commit()
    return ChainImportOut(**report.__dict__)


@providers_router.get("")
def list_providers(
    _: ReaderDep,
    state: StateDep,
    session: DbDep,
    chain_id: Annotated[int | None, Query(gt=0)] = None,
) -> list[ProviderStateOut]:
    service = ProviderStatusService(session, state.secrets)
    return [ProviderStateOut(**s.__dict__) for s in service.all_states(state.settings.usage_mode, chain_id=chain_id)]


def _settings_service(state: StateDep, session: DbDep) -> ProviderSettingsService:
    return ProviderSettingsService(session, state.secrets, state.settings.usage_mode)


SettingsDep = Annotated[ProviderSettingsService, Depends(_settings_service)]


@providers_router.get("/settings")
def provider_settings(_: ProvidersAdminDep, service: SettingsDep) -> list[ProviderSettingOut]:
    """Says whether a credential exists and where it comes from. The credential itself is never returned."""
    return [ProviderSettingOut(**vars(s)) for s in service.all()]


@providers_router.put("/{provider_id}/secret")
def save_provider_secret(
    provider_id: str, body: SecretIn, principal: ProvidersAdminDep, service: SettingsDep, session: DbDep
) -> ProviderSettingOut:
    setting = service.save(provider_id, body.value, principal=principal)
    session.commit()
    return ProviderSettingOut(**vars(setting))


@providers_router.delete("/{provider_id}/secret")
def remove_provider_secret(
    provider_id: str, principal: ProvidersAdminDep, service: SettingsDep, session: DbDep
) -> ProviderSettingOut:
    setting = service.remove(provider_id, principal=principal)
    session.commit()
    return ProviderSettingOut(**vars(setting))


@providers_router.post("/sync")
def sync_provider_config(_: ProvidersAdminDep, state: StateDep, session: DbDep) -> ProviderSyncOut:
    report = sync_providers(session, load_provider_catalog(state.settings.providers_config_path))
    session.commit()
    state.provider_sync_error = None
    return ProviderSyncOut(revision=report.revision, upserted=report.upserted, disabled_ids=list(report.disabled_ids))


@providers_router.post("/{provider_id}/health-checks", status_code=201)
def request_health_check(
    provider_id: str, principal: ProvidersAdminDep, state: StateDep, session: DbDep, response: Response
) -> JobOut:
    result = JobService(session, queue_app=state.queue_app, sandbox=state.sandbox).submit(
        job_type="provider.health_check",
        idempotency_key=f"api:health:{provider_id}:{uuid7()}",
        payload={"provider_id": provider_id},
        requested_by=principal.user_id,
        correlation_id=correlation_id_var.get(),
        usage_mode=state.settings.usage_mode,
    )
    session.commit()
    response.status_code = 201 if result.created else 200
    return JobOut.model_validate(result.job)
