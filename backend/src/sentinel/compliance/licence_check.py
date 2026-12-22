"""Dependency licence check: installed Python distributions vs. ``config/compliance/registry.yaml``.

Fails (exit 1) when an installed distribution is not registered, its version differs from the registered (checked)
version, its licence metadata differs from what was recorded, or a runtime dependency is not usable commercially.

    python -m sentinel.compliance.licence_check
"""

from __future__ import annotations

import argparse
import importlib.metadata as md
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from sentinel.compliance.registry import RegistryEntry, load_registry
from sentinel.core.config import REPO_ROOT

_SELF = "sentinel"
_COMMERCIAL_OK = {"ALLOWED", "ALLOWED_WITH_OBLIGATIONS"}


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def declared_licence(dist: md.Distribution) -> str:
    meta = dist.metadata
    expression = meta.get("License-Expression")
    if expression:
        return expression.strip()
    licence = (meta.get("License") or "").strip()
    if licence and "\n" not in licence and len(licence) <= 64:
        return licence
    classifiers = [c.split("::")[-1].strip() for c in (meta.get_all("Classifier") or []) if c.startswith("License ::")]
    return "; ".join(classifiers) or "UNKNOWN"


@dataclass(frozen=True)
class Problem:
    distribution: str
    message: str


def check(registry_path: Path) -> tuple[list[Problem], int]:
    registry = load_registry(registry_path)
    by_dist: dict[str, RegistryEntry] = {
        canonical(e.distribution): e for e in registry.components if e.distribution is not None
    }
    problems: list[Problem] = []
    checked = 0
    for dist in md.distributions():
        name = canonical(dist.metadata["Name"])
        if name == _SELF:
            continue
        checked += 1
        entry = by_dist.get(name)
        if entry is None:
            problems.append(Problem(name, "installed but not registered in registry.yaml"))
            continue
        if entry.version != dist.version:
            problems.append(
                Problem(name, f"installed {dist.version}, registry checked {entry.version}: re-check licence")
            )
        expected = entry.declared_licence or entry.licence_spdx
        actual = declared_licence(dist)
        if actual != expected:
            problems.append(Problem(name, f"licence metadata {actual!r} differs from registered {expected!r}"))
        if entry.scope == "runtime" and entry.commercial_status not in _COMMERCIAL_OK:
            problems.append(Problem(name, f"runtime dependency has status {entry.commercial_status}"))
    return problems, checked


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=REPO_ROOT / "config" / "compliance" / "registry.yaml")
    args = parser.parse_args(argv)
    problems, checked = check(args.registry)
    for problem in problems:
        print(f"FAIL {problem.distribution}: {problem.message}")
    print(f"licence check: {checked} installed distributions, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
