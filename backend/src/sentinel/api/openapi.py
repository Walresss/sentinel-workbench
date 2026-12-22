"""Writes the API contract from which the typed client of the user interface is generated (ADR-016).

    python -m sentinel.api.openapi

``frontend/openapi/openapi.json`` is committed. A test fails if it no longer matches the code.
"""

from __future__ import annotations

import json
from pathlib import Path

from sentinel.api.app import create_app
from sentinel.core.config import REPO_ROOT, Settings, get_settings

CONTRACT = REPO_ROOT / "frontend" / "openapi" / "openapi.json"


def render(settings: Settings) -> str:
    schema = create_app(settings, configure_logs=False).openapi()
    return json.dumps(schema, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def write(path: Path = CONTRACT) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render(get_settings()), encoding="utf-8", newline="\n")
    return path


if __name__ == "__main__":
    print(f"written: {write()}")
