"""Static layering checks (no database): routes -> services -> repositories -> database.

- API route modules contain HTTP mapping only: no SQLAlchemy, no ORM models, no repositories, and the only calls on
  a session object are ``commit``/``rollback`` (the request is the unit of work).
- SQL is built only in ``sentinel.db.repositories`` (and the ORM declarations in ``sentinel.db.models``).
- Repositories never commit and know nothing about HTTP.
- Nothing outside ``sentinel.api`` imports FastAPI/Starlette.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "sentinel"
ROUTES = sorted((SRC / "api" / "routes").glob("*.py"))
QUERY_BUILDERS = {"select", "insert", "update", "delete", "text", "func", "or_", "and_"}
SQL_ALLOWED = {SRC / "db" / "repositories.py", SRC / "db" / "models.py"}


def _tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _imports(tree: ast.Module) -> list[tuple[str, set[str]]]:
    found: list[tuple[str, set[str]]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            found.append((node.module, {a.name for a in node.names}))
        elif isinstance(node, ast.Import):
            found.extend((a.name, set()) for a in node.names)
    return found


def _rel(path: Path) -> str:
    return path.relative_to(SRC.parent).as_posix()


def test_route_modules_exist() -> None:
    assert {p.stem for p in ROUTES} >= {"auth", "jobs", "compliance", "health", "system"}


@pytest.mark.parametrize("path", ROUTES, ids=lambda p: p.stem)
def test_routes_do_not_touch_the_database_layer(path: Path) -> None:
    tree = _tree(path)
    for module, _ in _imports(tree):
        assert not module.startswith("sqlalchemy"), f"{_rel(path)} imports {module}"
        assert module not in ("sentinel.db.models", "sentinel.db.repositories"), f"{_rel(path)} imports {module}"
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "session"
        ):
            assert node.func.attr in ("commit", "rollback"), (
                f"{_rel(path)}:{node.lineno} calls session.{node.func.attr}"
            )


def test_sql_is_built_only_in_repositories() -> None:
    offenders = []
    for path in SRC.rglob("*.py"):
        if path in SQL_ALLOWED:
            continue
        for module, names in _imports(_tree(path)):
            if module.startswith("sqlalchemy") and module != "sqlalchemy.orm" and names & QUERY_BUILDERS:
                offenders.append(f"{_rel(path)}: {module} {sorted(names & QUERY_BUILDERS)}")
            if module == "sqlalchemy.dialects.postgresql" and "insert" in names:
                offenders.append(f"{_rel(path)}: postgresql insert")
    assert offenders == []


def test_repositories_never_commit_or_know_http() -> None:
    tree = _tree(SRC / "db" / "repositories.py")
    calls = {n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
    assert not calls & {"commit", "rollback", "close"}
    assert not [m for m, _ in _imports(tree) if m.startswith(("fastapi", "starlette", "sentinel.api"))]


def test_http_frameworks_stay_in_the_api_package() -> None:
    offenders = [
        f"{_rel(path)}: {module}"
        for path in SRC.rglob("*.py")
        if "api" not in path.relative_to(SRC).parts
        for module, _ in _imports(_tree(path))
        if module.startswith(("fastapi", "starlette", "sentinel.api"))
    ]
    # uvicorn is only started from sentinel/api/__main__.py; nothing else may depend on the web layer
    assert offenders == []
