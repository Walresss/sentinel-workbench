"""Starts Slither from its own folder. Runs only inside the sandbox; Sentinel never imports Slither (ADR-045)."""

import os
import sys
from pathlib import Path

# One folder for each wheel, so that no package can replace a file of another.
sys.path[:0] = sorted(str(folder) for folder in (Path(__file__).resolve().parent / "site").iterdir())

# Slither looks for project files in all parent folders, and the sandbox refuses to show those. Python 3.14 answers
# "not a folder" there; this version raises an error instead.
Path.is_dir = lambda self, **_: os.path.isdir(self)  # type: ignore[method-assign]

from slither.__main__ import main  # type: ignore[import-not-found]  # noqa: E402

sys.argv[0] = "slither"
main()
