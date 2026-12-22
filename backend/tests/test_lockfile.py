"""requirements.lock.txt integrity: every pin is exact and hashed, and the running venv matches it exactly."""

from __future__ import annotations

import importlib.metadata as md
import json
import re
from pathlib import Path

from sentinel.compliance.registry import load_registry
from sentinel.core.config import REPO_ROOT

LOCK = Path(__file__).resolve().parents[1] / "requirements.lock.txt"
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s\\;]+)")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _requirements() -> dict[str, tuple[str, list[str]]]:
    """Join backslash continuations and return {name: (version, [sha256 hashes])}."""
    text = LOCK.read_text(encoding="utf-8")
    logical = re.sub(r"\\\n\s*", " ", text)
    found: dict[str, tuple[str, list[str]]] = {}
    for line in logical.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = PIN.match(line)
        assert match, f"not an exact pin: {line[:80]}"
        hashes = re.findall(r"--hash=sha256:([0-9a-f]{64})\b", line)
        found[_norm(match.group(1))] = (match.group(2), hashes)
    return found


def test_every_pin_is_hashed() -> None:
    reqs = _requirements()
    assert len(reqs) >= 50
    assert {name for name, (_, hashes) in reqs.items() if not hashes} == set()
    assert {"pip", "setuptools", "procrastinate", "psycopg"} <= reqs.keys()


def test_lock_has_no_local_paths_or_indexes() -> None:
    text = LOCK.read_text(encoding="utf-8")
    for forbidden in ("--index-url", "--extra-index-url", "--trusted-host", "file://", ":\\", "Users/", "/home/"):
        assert forbidden not in text


def test_installed_environment_matches_lock() -> None:
    locked = {name: version for name, (version, _) in _requirements().items()}
    installed = {
        _norm(d.metadata["Name"]): d.version for d in md.distributions() if _norm(d.metadata["Name"]) != "sentinel"
    }
    assert installed == locked


def test_every_npm_package_that_ships_is_registered() -> None:
    lock = json.loads((REPO_ROOT / "frontend" / "package-lock.json").read_text(encoding="utf-8"))
    shipped = {
        path.removeprefix("node_modules/"): (entry["version"], entry["license"])
        for path, entry in lock["packages"].items()
        if path and not entry.get("dev") and not entry.get("devOptional")
    }
    registry = load_registry(REPO_ROOT / "config" / "compliance" / "registry.yaml")
    registered = {c.name: (c.version, c.licence_spdx) for c in registry.components if c.id.startswith("npm:")}
    assert "react" in shipped and shipped == registered
