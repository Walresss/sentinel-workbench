"""Application factory: ``create_app()`` wires settings, database, queue, sandbox status and routes."""

from __future__ import annotations

import logging
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi import FastAPI, Request, Response

import sentinel.jobs.builtin  # noqa: F401 - registers job types
from sentinel import __version__
from sentinel.api import frontend, guards, problems
from sentinel.api.routes import (
    analysis,
    auth,
    campaigns,
    chains,
    compliance,
    contracts,
    discovery,
    findings,
    health,
    jobs,
    programs,
    reports,
    system,
    validation,
)
from sentinel.api.state import AppState
from sentinel.compliance.registry import load_registry, sync_registry
from sentinel.core.artifacts import FilesystemArtifactStore
from sentinel.core.config import BACKEND_ROOT, Settings, get_settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.ids import uuid7
from sentinel.core.logging import configure_logging, correlation_id_var
from sentinel.db.session import make_engine, make_session_factory, transaction
from sentinel.jobs.queue import deferral_app
from sentinel.providers.catalog import load_provider_catalog, sync_providers
from sentinel.sandbox import build_sandbox_runner
from sentinel.secrets import build_secret_provider

logger = logging.getLogger("sentinel.api")
STATEMENT_TIMEOUT_S = 30
CLIENT_BUDGET_FACTOR = 5  # requests per address, for all its sessions together
_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
}


def alembic_heads() -> frozenset[str]:
    config = Config(str(BACKEND_ROOT / "alembic.ini"))
    return frozenset(ScriptDirectory.from_config(config).get_heads())


def build_state(settings: Settings) -> AppState:
    engine = make_engine(settings, statement_timeout_s=STATEMENT_TIMEOUT_S)
    return AppState(
        settings=settings,
        engine=engine,
        factory=make_session_factory(engine),
        queue_app=deferral_app(),
        sandbox=build_sandbox_runner(settings),
        artifacts=FilesystemArtifactStore(settings.artifact_root),
        registry=load_registry(settings.compliance_registry_path),  # invalid file -> fail fast
        alembic_heads=alembic_heads(),
        secrets=build_secret_provider(settings),
    )


def create_app(settings: Settings | None = None, *, configure_logs: bool = True) -> FastAPI:
    settings = settings or get_settings()
    if configure_logs:
        configure_logging(settings.log_level, json_output=settings.log_json)
    state = build_state(settings)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            with transaction(state.factory) as session:
                report = sync_registry(session, state.registry)
            state.registry_sync_error = None
            logger.info("compliance registry synced", extra={"revision": report.revision, "stale": report.stale_ids})
        except Exception as exc:  # noqa: BLE001 - DB not migrated/unreachable: readiness reports it
            state.registry_sync_error = type(exc).__name__
            logger.error("compliance registry sync failed", extra={"error": type(exc).__name__})
        try:
            with transaction(state.factory) as session:
                provider_report = sync_providers(session, load_provider_catalog(settings.providers_config_path))
            state.provider_sync_error = None
            logger.info("provider config synced", extra={"revision": provider_report.revision})
        except SentinelError as exc:  # e.g. chains not imported yet: provider status reports it
            state.provider_sync_error = exc.safe_message
            logger.warning("provider config not synced", extra={"reason": exc.safe_message})
        except Exception as exc:  # noqa: BLE001 - DB not migrated/unreachable: readiness reports it
            state.provider_sync_error = type(exc).__name__
            logger.error("provider config sync failed", extra={"error": type(exc).__name__})
        yield
        state.engine.dispose()

    hosts = guards.allowed_hosts(settings.api_host, settings.allowed_hosts)
    app = FastAPI(
        title="PROJECT SENTINEL API",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,  # the page would load scripts of another site into this origin (ADR-044)
        redoc_url=None,
        openapi_url="/openapi.json" if settings.environment == "development" else None,
    )
    app.state.sentinel = state
    problems.install(app)
    app.add_middleware(guards.BodyLimit)

    @app.middleware("http")
    async def request_context(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        incoming = request.headers.get("X-Request-ID", "")
        request_id = incoming if _REQUEST_ID.fullmatch(incoming) else uuid7().hex
        token = correlation_id_var.set(request_id)
        try:
            client = request.client.host if request.client else "unknown"
            session_cookie = request.cookies.get(state.session_cookie)
            key = f"s:{session_cookie[:16]}" if session_cookie else f"ip:{client}"
            # The cookie is not checked yet, so a client that keeps changing it is counted by its address as well.
            retry = state.limiter.hit(f"all:{client}", settings.rate_limit_per_minute * CLIENT_BUDGET_FACTOR)
            retry = state.limiter.hit(key, settings.rate_limit_per_minute) or retry
            announced = request.headers.get("content-length", "0")
            if not guards.host_is_allowed(request.headers.get("host"), hosts):
                response: Response = problems.problem(
                    421, "this server does not answer for the requested host name", ErrorClass.INVALID_INPUT
                )
            elif not announced.isdigit() or int(announced) > guards.body_limit(request.url.path):
                response = problems.problem(413, "the request body is too large", ErrorClass.INVALID_INPUT)
            elif retry is not None:
                response = problems.problem(
                    429,
                    "request rate limit exceeded",
                    ErrorClass.RATE_LIMITED,
                    headers={"Retry-After": str(max(1, int(retry)))},
                )
            else:
                try:
                    response = await call_next(request)
                except Exception:
                    logger.exception("unhandled error", extra={"path": request.url.path})
                    response = problems.problem(500, "internal error (see server log)", ErrorClass.PERMANENT)
            response.headers["X-Request-ID"] = request_id
            for header, value in _SECURITY_HEADERS.items():
                response.headers.setdefault(header, value)
            if settings.cookie_secure:
                response.headers["Strict-Transport-Security"] = "max-age=31536000"
            if request.url.path.startswith("/api/"):
                response.headers["Cache-Control"] = "no-store"
                response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
            return response
        finally:
            correlation_id_var.reset(token)

    app.include_router(health.router)
    app.include_router(auth.router)
    app.include_router(jobs.router)
    app.include_router(compliance.router)
    app.include_router(system.router)
    app.include_router(chains.router)
    app.include_router(chains.providers_router)
    app.include_router(campaigns.router)
    app.include_router(discovery.router)
    app.include_router(contracts.router)
    app.include_router(analysis.router)
    app.include_router(findings.router)
    app.include_router(validation.router)
    app.include_router(programs.router)
    app.include_router(reports.router)
    frontend.install(app, settings.frontend_dist)  # last: it answers every other path
    return app
