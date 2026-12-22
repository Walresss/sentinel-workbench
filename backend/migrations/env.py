"""Alembic environment: online migrations only, URL from settings (never from alembic.ini)."""

from __future__ import annotations

from alembic import context
from sqlalchemy import create_engine, pool

from sentinel.db.models import Base, owned_by_sentinel

config = context.config
target_metadata = Base.metadata


def _database_url() -> str:
    explicit = config.attributes.get("db_url") or context.get_x_argument(as_dictionary=True).get("db_url")
    if explicit:
        return str(explicit)
    from sentinel.core.config import get_settings

    return get_settings().sqlalchemy_url


def run_migrations_online() -> None:
    engine = create_engine(_database_url(), poolclass=pool.NullPool, hide_parameters=True)
    with engine.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            include_name=owned_by_sentinel,
        )
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    raise SystemExit("Offline (SQL script) migrations are not supported; run against a database.")
run_migrations_online()
