"""Creates a stopped process in an AppContainer and hands it to the worker, then ends (ADR-045).

Why a second process: Windows starts a program with a restricted token only if that token was made from the caller's
own. The worker often runs with Python from the Microsoft Store, and Windows then gives every container made from its
token a capability of that package. The broker is the pinned Python without a package. It gets the numbers of the
handles that it may use on stdin and answers with two more. It starts nothing: the worker checks the created process
and lets it run, or not.
"""

import importlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
# Loaded by its file name: ``sentinel.sandbox`` would import libraries that this interpreter does not have.
sys.path.insert(0, str(Path(__file__).resolve().parent))

if __name__ == "__main__":
    win32 = importlib.import_module("win32")

    try:
        print(json.dumps({"created": win32.create_isolated(**json.load(sys.stdin))}))
    except Exception as exc:  # noqa: BLE001 - the worker needs an answer in every case
        print(json.dumps({"failed": getattr(exc, "safe_message", type(exc).__name__)}))
