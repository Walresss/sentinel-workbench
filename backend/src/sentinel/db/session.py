"""Engine and session factory. Schema changes happen only through Alembic migrations, never create_all()."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from sentinel.core.config import Settings
from sentinel.core.logging import register_secret


def make_engine(settings: Settings, *, statement_timeout_s: int | None = None) -> Engine:
    """``statement_timeout_s`` is for the API: no request may keep the database busy without end."""
    url = settings.sqlalchemy_url
    register_secret(url)
    register_secret(make_url(url).password)
    arguments: dict[str, object] = {"connect_timeout": 5, "application_name": "sentinel"}
    if statement_timeout_s is not None:
        arguments["options"] = f"-c statement_timeout={statement_timeout_s * 1000}"
    return create_engine(
        url,
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=5,
        hide_parameters=True,
        connect_args=arguments,
    )


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)


@contextmanager
def transaction(factory: sessionmaker[Session]) -> Iterator[Session]:
    """One unit of work: commit on success, rollback on any exception."""
    session = factory()
    try:
        yield session
        session.commit()
    except BaseException:
        session.rollback()
        raise
    finally:
        session.close()
