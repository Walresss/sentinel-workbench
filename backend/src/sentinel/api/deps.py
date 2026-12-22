"""FastAPI dependencies: DB session, authenticated principal (+CSRF on mutations), permission checks."""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Iterator
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from sentinel.api.state import AppState
from sentinel.auth.permissions import Permission
from sentinel.auth.service import AuthService, Principal
from sentinel.core.errors import ErrorClass, SentinelError

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
CSRF_HEADER = "X-CSRF-Token"


def get_state(request: Request) -> AppState:
    state: AppState = request.app.state.sentinel
    return state


StateDep = Annotated[AppState, Depends(get_state)]


def db_session(state: StateDep) -> Iterator[Session]:
    session = state.factory()
    try:
        yield session
    finally:
        # Anything not committed by the route is rolled back. If the connection is gone, the database has done it, and
        # the answer that is already on its way must not be cut off.
        with contextlib.suppress(OperationalError):
            session.close()


DbDep = Annotated[Session, Depends(db_session)]


def current_principal(request: Request, state: StateDep, session: DbDep) -> Principal:
    auth = AuthService(session, state.settings)
    principal = auth.authenticate(request.cookies.get(state.session_cookie))
    if request.method not in SAFE_METHODS:
        auth.check_csrf(principal, request.headers.get(CSRF_HEADER))
    session.commit()  # persists the sliding idle expiry
    request.state.principal = principal
    return principal


PrincipalDep = Annotated[Principal, Depends(current_principal)]


def require(permission: Permission) -> Callable[[Principal], Principal]:
    def _check(principal: PrincipalDep) -> Principal:
        if permission not in principal.permissions:
            raise SentinelError(ErrorClass.PERMISSION_DENIED, f"permission '{permission.value}' required")
        return principal

    return _check


def has_permission_optional(request: Request, state: AppState, permission: Permission) -> bool:
    """For public endpoints that show more to privileged callers; never raises for anonymous requests."""
    token = request.cookies.get(state.session_cookie)
    if not token:
        return False
    with state.factory() as session:
        try:
            principal = AuthService(session, state.settings).authenticate(token)
        except SentinelError:
            return False
    return permission in principal.permissions
