"""Live tests use the real provider catalog; everything else runs with external RPC providers switched off."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.core.config import REPO_ROOT, Settings

from ..conftest import make_settings


@pytest.fixture(scope="session")
def settings(test_database: str, artifact_root: Path) -> Settings:
    return make_settings(test_database, artifact_root, providers_config_path=REPO_ROOT / "config" / "providers.yaml")
