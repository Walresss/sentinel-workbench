"""Software bill of materials in the CycloneDX 1.6 JSON format, from the two lock files and the licence registry.

    python -m sentinel.compliance.sbom           write docs/release/sbom.cdx.json
    python -m sentinel.compliance.sbom --check   exit 1 if that file is not up to date

It lists the Python and npm packages of the lock files. ``scope: required`` is part of the running application,
``excluded`` only builds and tests it. The same input gives the same bytes: there is no time and no random number in it.
Runtimes and servers (Python, Node.js, PostgreSQL) are operator installations and named in THIRD_PARTY_COMPONENTS.md.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import quote

from sentinel import __version__
from sentinel.compliance.licence_check import canonical
from sentinel.compliance.registry import load_registry
from sentinel.core.config import BACKEND_ROOT, REPO_ROOT

TARGET = REPO_ROOT / "docs" / "release" / "sbom.cdx.json"
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)")
_SPDX_ID = re.compile(r"[A-Za-z0-9.+-]+")


def _licences(value: str | None) -> list[dict[str, Any]]:
    if not value:
        return []
    if _SPDX_ID.fullmatch(value):
        return [{"license": {"id": value}}]
    return [{"expression": value.removeprefix("(").removesuffix(")")}]


def _component(purl: str, name: str, version: str, licence: str | None, required: bool) -> dict[str, Any]:
    found: dict[str, Any] = {"type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl}
    found["scope"] = "required" if required else "excluded"
    if licence:
        found["licenses"] = _licences(licence)
    return found


def _python() -> list[dict[str, Any]]:
    entries = {canonical(e.distribution): e for e in _registry() if e.distribution}
    components = []
    for line in (BACKEND_ROOT / "requirements.lock.txt").read_text(encoding="utf-8").splitlines():
        pin = _PIN.match(line)
        if pin is None:
            continue
        name, version = canonical(pin[1]), pin[2]
        entry = entries[name]  # an unregistered package stops here, as in the licence check
        components.append(
            _component(f"pkg:pypi/{name}@{version}", name, version, entry.licence_spdx, entry.scope == "runtime")
        )
    return components


def _npm() -> list[dict[str, Any]]:
    lock = json.loads((REPO_ROOT / "frontend" / "package-lock.json").read_text(encoding="utf-8"))
    components: dict[str, dict[str, Any]] = {}
    for path, entry in lock["packages"].items():
        if not path:
            continue
        name = path.rpartition("node_modules/")[2]
        purl = f"pkg:npm/{quote(name, safe='/')}@{entry['version']}"
        required = not entry.get("dev") and not entry.get("devOptional")
        found = _component(purl, name, entry["version"], entry.get("license"), required)
        digest = base64.b64decode(entry["integrity"].removeprefix("sha512-")).hex()
        found["hashes"] = [{"alg": "SHA-512", "content": digest}]
        # The same version may lie in several folders; it counts as required if one of them is.
        if purl not in components or required:
            components[purl] = found
    return list(components.values())


def _registry() -> tuple[Any, ...]:
    return tuple(load_registry(REPO_ROOT / "config" / "compliance" / "registry.yaml").components)


def render() -> str:
    components = sorted([*_python(), *_npm()], key=lambda c: str(c["purl"]))
    root = {"type": "application", "bom-ref": "sentinel", "name": "project-sentinel", "version": __version__}
    content = json.dumps([root, components], sort_keys=True)
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, content)}",
        "version": 1,
        "metadata": {"component": root},
        "components": components,
    }
    return json.dumps(document, indent=1, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="software bill of materials")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--out", type=Path, default=TARGET)
    args = parser.parse_args(argv)
    text = render()
    if args.check:
        current = args.out.is_file() and args.out.read_text(encoding="utf-8") == text
        print("SBOM is up to date" if current else "SBOM is out of date: run python -m sentinel.compliance.sbom")
        return 0 if current else 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8", newline="\n")
    print(f"written: {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
