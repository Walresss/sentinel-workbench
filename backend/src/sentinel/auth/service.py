"""Login, opaque DB sessions, CSRF tokens, lockout and user management (ADR-021).

Session and CSRF tokens are random 256-bit values; only their SHA-256 digests are stored. Mutating requests must
send the CSRF token in a header; it is compared in constant time with the stored digest.
"""

from __future__ import annotations

import hmac
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from sentinel.audit import service as audit
from sentinel.auth.passwords import check_password_policy, hash_password, verify_password
from sentinel.auth.permissions import ROLE_PERMISSIONS, Permission, has_permission
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.ids import new_token, sha256_bytes
from sentinel.db.models import ROLES, AppUser, UserSession
from sentinel.db.repositories import UserRepository

_GENERIC_LOGIN_ERROR = "invalid username or password, or the account is locked"
_SLIDE_EVERY = timedelta(seconds=60)


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    username: str
    role: str
    session_id: uuid.UUID
    csrf_secret_hash: bytes

    @property
    def permissions(self) -> frozenset[Permission]:
        return ROLE_PERMISSIONS.get(self.role, frozenset())


@dataclass(frozen=True)
class SessionIssued:
    session_token: str
    csrf_token: str
    user: AppUser
    absolute_expires_at: datetime


def require_user(session: Session, principal: Principal, permission: Permission) -> uuid.UUID:
    """Only an active local user who still holds the permission decides. Checked against the stored user."""
    user = UserRepository(session).get(principal.user_id)
    if user is None or not user.is_active or user.role != principal.role:
        raise SentinelError(ErrorClass.PERMISSION_DENIED, "this is decided by signed-in users only")
    if permission not in principal.permissions:
        raise SentinelError(ErrorClass.PERMISSION_DENIED, f"permission '{permission.value}' required")
    return user.id


class AuthService:
    def __init__(self, session: Session, settings: Settings) -> None:
        self._s = session
        self._cfg = settings
        self._users = UserRepository(session)

    # --- login / logout ---------------------------------------------------------------------------------------
    def login(self, username: str, password: str, *, client_ip: str | None, user_agent: str | None) -> SessionIssued:
        now = datetime.now(UTC)
        user = self._users.get_by_username_for_update(username.strip().lower())
        valid, new_hash = verify_password(password, user.password_hash if user else None)
        if user is None:
            audit.record(
                self._s,
                actor_type="system",
                actor_id=None,
                action="auth.login_failed",
                object_type="app_user",
                object_id=None,
                details={"reason": "unknown_user"},
            )
            raise SentinelError(ErrorClass.AUTH_FAILED, _GENERIC_LOGIN_ERROR)
        if not user.is_active or (user.locked_until is not None and user.locked_until > now):
            audit.record(
                self._s,
                actor_type="system",
                actor_id=user.id,
                action="auth.login_rejected",
                object_type="app_user",
                object_id=str(user.id),
                details={"reason": "inactive" if not user.is_active else "locked"},
            )
            raise SentinelError(ErrorClass.AUTH_FAILED, _GENERIC_LOGIN_ERROR)
        if not valid:
            user.failed_login_count += 1
            details: dict[str, object] = {"reason": "bad_password", "failures": user.failed_login_count}
            if user.failed_login_count >= self._cfg.login_max_failures:
                user.locked_until = now + timedelta(minutes=self._cfg.login_lockout_minutes)
                user.failed_login_count = 0
                details["locked_until"] = user.locked_until.isoformat()
            audit.record(
                self._s,
                actor_type="system",
                actor_id=user.id,
                action="auth.login_failed",
                object_type="app_user",
                object_id=str(user.id),
                details=details,
            )
            raise SentinelError(ErrorClass.AUTH_FAILED, _GENERIC_LOGIN_ERROR)

        if new_hash:
            user.password_hash = new_hash
        user.failed_login_count = 0
        user.locked_until = None
        user.last_login_at = now
        session_token, csrf_token = new_token(), new_token()
        absolute = now + timedelta(hours=self._cfg.session_absolute_hours)
        self._users.add_session(
            UserSession(
                user_id=user.id,
                token_hash=sha256_bytes(session_token),
                csrf_secret_hash=sha256_bytes(csrf_token),
                idle_expires_at=min(now + timedelta(minutes=self._cfg.session_idle_minutes), absolute),
                absolute_expires_at=absolute,
                ip_hash=sha256_bytes(client_ip) if client_ip else None,
                user_agent_hash=sha256_bytes(user_agent) if user_agent else None,
            )
        )
        audit.record(
            self._s,
            actor_type="user",
            actor_id=user.id,
            action="auth.login",
            object_type="app_user",
            object_id=str(user.id),
        )
        self._s.flush()
        return SessionIssued(session_token, csrf_token, user, absolute)

    def logout(self, principal: Principal) -> None:
        self._users.revoke_session(principal.session_id)
        audit.record(
            self._s,
            actor_type="user",
            actor_id=principal.user_id,
            action="auth.logout",
            object_type="user_session",
            object_id=str(principal.session_id),
        )

    # --- request authentication -----------------------------------------------------------------------------
    def authenticate(self, session_token: str | None) -> Principal:
        if not session_token or len(session_token) > 256:
            raise SentinelError(ErrorClass.AUTH_FAILED, "authentication required")
        now = datetime.now(UTC)
        row = self._users.find_valid_session(sha256_bytes(session_token), now)
        if row is None:
            raise SentinelError(ErrorClass.AUTH_FAILED, "authentication required")
        user_session, user = row
        if now - user_session.last_seen_at > _SLIDE_EVERY:
            user_session.last_seen_at = now
            user_session.idle_expires_at = min(
                now + timedelta(minutes=self._cfg.session_idle_minutes), user_session.absolute_expires_at
            )
        return Principal(user.id, user.username, user.role, user_session.id, user_session.csrf_secret_hash)

    @staticmethod
    def check_csrf(principal: Principal, header_value: str | None) -> None:
        if not header_value or len(header_value) > 256:
            raise SentinelError(ErrorClass.PERMISSION_DENIED, "missing CSRF token")
        if not hmac.compare_digest(sha256_bytes(header_value), principal.csrf_secret_hash):
            raise SentinelError(ErrorClass.PERMISSION_DENIED, "invalid CSRF token")

    # --- user management -------------------------------------------------------------------------------------
    def create_user(
        self, *, username: str, display_name: str, role: str, password: str, created_by: uuid.UUID | None
    ) -> AppUser:
        username = username.strip().lower()
        if role not in ROLES:
            raise SentinelError(ErrorClass.INVALID_INPUT, "unknown role")
        self._check_password(password, username)
        if self._users.username_exists(username):
            raise SentinelError(ErrorClass.CONFLICT, "username already exists")
        user = self._users.add(
            AppUser(username=username, display_name=display_name, role=role, password_hash=hash_password(password))
        )
        audit.record(
            self._s,
            actor_type="user" if created_by else "system",
            actor_id=created_by,
            action="user.created",
            object_type="app_user",
            object_id=str(user.id),
            details={"username": username, "role": role},
        )
        return user

    def _check_password(self, password: str, username: str) -> None:
        try:
            check_password_policy(password, min_length=self._cfg.password_min_length, username=username)
        except ValueError as exc:
            raise SentinelError(ErrorClass.INVALID_INPUT, str(exc)) from None

    def set_password(self, username: str, password: str) -> None:
        """For the operator of this machine (CLI). Ends every session and the lockout of the account."""
        user = self._local_account(username)
        self._check_password(password, user.username)
        user.password_hash = hash_password(password)
        user.failed_login_count, user.locked_until = 0, None
        self._users.revoke_sessions_of(user.id)
        self._account_changed(user, "user.password_set")

    def set_active(self, username: str, active: bool) -> None:
        """For the operator of this machine (CLI). A disabled account loses its sessions and keeps its history."""
        user = self._local_account(username)
        user.is_active = active
        self._users.revoke_sessions_of(user.id)
        self._account_changed(user, "user.enabled" if active else "user.disabled")

    def _local_account(self, username: str) -> AppUser:
        user = self._users.get_by_username_for_update(username.strip().lower())
        if user is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "no user with this username")
        return user

    def _account_changed(self, user: AppUser, action: str) -> None:
        audit.record(
            self._s, actor_type="system", actor_id=None, action=action, object_type="app_user", object_id=str(user.id),
            details={"username": user.username, "by": "local operator (CLI)"},
        )  # fmt: skip

    def get_user(self, user_id: uuid.UUID) -> AppUser:
        user = self._users.get(user_id)
        if user is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "user not found")
        return user

    def local_operator(self, username: str, permission: Permission) -> uuid.UUID:
        """User a local CLI action is attributed to (the CLI already holds database access, so no password): it must
        exist, be active and hold the permission the API would require."""
        user = self._users.get_by_username_for_update(username)
        if user is None or not user.is_active:
            raise SentinelError(ErrorClass.NOT_FOUND, "no active user with this username")
        if not has_permission(user.role, permission):
            raise SentinelError(ErrorClass.PERMISSION_DENIED, f"permission '{permission.value}' required")
        return user.id

    def local_principal(self, username: str, permission: Permission) -> Principal:
        """The same local operator for services that check the acting user themselves. It is not a session."""
        self.local_operator(username, permission)
        user = self._users.get_by_username_for_update(username)
        assert user is not None
        return Principal(user.id, user.username, user.role, session_id=uuid.UUID(int=0), csrf_secret_hash=b"")

    def people(self) -> list[AppUser]:
        """Who is behind an id in a history. Callers may show names and roles only."""
        return self._users.list_all()

    def list_users(self) -> list[AppUser]:
        return self._users.list_all()
