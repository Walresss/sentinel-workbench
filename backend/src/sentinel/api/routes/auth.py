"""/api/v1/auth and /api/v1/admin/users."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response

from sentinel.api.deps import DbDep, PrincipalDep, StateDep, require
from sentinel.api.schemas import CreateUserRequest, LoginOut, LoginRequest, MeOut, PersonOut, UserOut
from sentinel.auth.permissions import Permission
from sentinel.auth.service import AuthService, Principal
from sentinel.core.errors import ErrorClass, SentinelError

router = APIRouter(prefix="/api/v1", tags=["auth"])
LOGIN_LIMIT_PER_MINUTE = 10


@router.post("/auth/login")
def login(body: LoginRequest, request: Request, response: Response, state: StateDep, session: DbDep) -> LoginOut:
    client_ip = request.client.host if request.client else "unknown"
    retry = state.limiter.hit(f"login:{client_ip}", LOGIN_LIMIT_PER_MINUTE)
    if retry is not None:
        raise SentinelError(ErrorClass.RATE_LIMITED, "too many login attempts", retry_after_s=retry)
    auth = AuthService(session, state.settings)
    try:
        issued = auth.login(
            body.username, body.password, client_ip=client_ip, user_agent=request.headers.get("user-agent")
        )
    except SentinelError:
        session.commit()  # keep the failure counter, lockout and audit event
        raise
    session.commit()
    max_age = state.settings.session_absolute_hours * 3600
    secure = state.settings.cookie_secure
    response.set_cookie(
        state.session_cookie,
        issued.session_token,
        max_age=max_age,
        httponly=True,
        secure=secure,
        samesite="strict",
        path="/",
    )
    # Readable by the SPA (double-submit); useless without the HttpOnly session cookie.
    response.set_cookie(
        state.csrf_cookie,
        issued.csrf_token,
        max_age=max_age,
        httponly=False,
        secure=secure,
        samesite="strict",
        path="/",
    )
    return LoginOut(
        user=UserOut.model_validate(issued.user), csrf_token=issued.csrf_token, expires_at=issued.absolute_expires_at
    )


@router.post("/auth/logout", status_code=204)
def logout(principal: PrincipalDep, response: Response, state: StateDep, session: DbDep) -> Response:
    AuthService(session, state.settings).logout(principal)
    session.commit()
    response.delete_cookie(state.session_cookie, path="/")
    response.delete_cookie(state.csrf_cookie, path="/")
    response.status_code = 204
    return response


@router.get("/auth/me")
def me(principal: PrincipalDep, state: StateDep, session: DbDep) -> MeOut:
    user = AuthService(session, state.settings).get_user(principal.user_id)
    return MeOut(user=UserOut.model_validate(user), permissions=sorted(p.value for p in principal.permissions))


ReaderDep = Annotated[Principal, Depends(require(Permission.READ))]


@router.get("/people")
def list_people(_: ReaderDep, state: StateDep, session: DbDep) -> list[PersonOut]:
    """Names for the ids in histories and approvals: no login names, no activity."""
    return [PersonOut.model_validate(u) for u in AuthService(session, state.settings).people()]


AdminDep = Annotated[Principal, Depends(require(Permission.USERS_MANAGE))]


@router.get("/admin/users")
def list_users(_: AdminDep, state: StateDep, session: DbDep) -> list[UserOut]:
    return [UserOut.model_validate(u) for u in AuthService(session, state.settings).list_users()]


@router.post("/admin/users", status_code=201)
def create_user(body: CreateUserRequest, principal: AdminDep, state: StateDep, session: DbDep) -> UserOut:
    user = AuthService(session, state.settings).create_user(
        username=body.username,
        display_name=body.display_name,
        role=body.role,
        password=body.password,
        created_by=principal.user_id,
    )
    session.commit()
    return UserOut.model_validate(user)
