"""Where the PowerShell scripts look for the data folder. Nothing is installed or started."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from sentinel.core.config import REPO_ROOT

pytestmark = pytest.mark.skipif(os.name != "nt", reason="the scripts are for Windows")


def home(scripts: Path, **extra: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("SENTINEL_")} | extra
    command = f". '{scripts / 'Paths.ps1'}'; Get-SentinelHome"
    done = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command],
        env=env, capture_output=True, text=True, timeout=60, check=True,
    )  # fmt: skip
    return done.stdout.strip()


def test_the_data_folder_is_the_variable_then_the_note_then_the_default(tmp_path: Path) -> None:
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    shutil.copy(REPO_ROOT / "scripts" / "Paths.ps1", scripts)
    assert home(scripts, LOCALAPPDATA=r"C:\Local") == r"C:\Local\Sentinel"
    (tmp_path / ".sentinel-home").write_text("D:\\Data folder\n", "utf-8")
    assert home(scripts) == r"D:\Data folder"
    assert home(scripts, SENTINEL_HOME=r"E:\Other") == r"E:\Other"


def test_no_script_names_a_folder_of_one_computer() -> None:
    for path in [*(REPO_ROOT / "scripts").rglob("*.ps1"), *REPO_ROOT.glob("*.cmd")]:
        text = path.read_text("utf-8-sig")
        assert "C:\\Users\\" not in text and "SentinelDev" not in text, path.name
