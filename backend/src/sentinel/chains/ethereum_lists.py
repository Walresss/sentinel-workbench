"""``EthereumListsChainsProvider``: chain metadata from the pinned, vendored ethereum-lists/chains copy (MIT).

Reads only local files listed in ``SOURCE.yaml`` and verifies each file's SHA-256 before parsing, so a modified
or extra file is rejected instead of silently imported. No network access. Public RPC URLs in the records are
third-party endpoints with unreviewed terms: only their count is kept, they are never turned into providers.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from sentinel.core.errors import ErrorClass, SentinelError

COMPONENT_ID = "data:ethereum-lists-chains"
_FILE_RE = re.compile(r"^eip155-(\d{1,12})\.json$")
_MAX_FILE_BYTES = 256 * 1024
_URL_RE = re.compile(r"^https://[^\s]{1,300}$")


@dataclass(frozen=True)
class ChainRecord:
    chain_id: int
    name: str
    short_name: str | None
    chain_label: str | None
    native_currency_name: str | None
    native_currency_symbol: str | None
    native_currency_decimals: int | None
    is_testnet: bool
    capabilities: list[str]
    extras: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ChainDataSet:
    revision: str  # upstream commit of the vendored copy
    records: list[ChainRecord]


def _text(value: Any, limit: int = 200) -> str | None:
    return value[:limit] if isinstance(value, str) and value.strip() else None


def _record(chain_id: int, raw: dict[str, Any], upstream_rpc_count: int) -> ChainRecord:
    if "rpc" in raw:
        raise SentinelError(
            ErrorClass.INVALID_INPUT, f"eip155-{chain_id}.json: vendored records must not contain RPC endpoint lists"
        )
    if raw.get("chainId") != chain_id:
        raise SentinelError(ErrorClass.INVALID_INPUT, f"eip155-{chain_id}.json declares chainId {raw.get('chainId')}")
    name = _text(raw.get("name"))
    if name is None:
        raise SentinelError(ErrorClass.INVALID_INPUT, f"chain {chain_id} has no name")
    currency_raw = raw.get("nativeCurrency")
    currency: dict[str, Any] = currency_raw if isinstance(currency_raw, dict) else {}
    decimals = currency.get("decimals")
    explorers = [
        {"name": _text(e.get("name"), 100), "url": e["url"], "standard": _text(e.get("standard"), 40)}
        for e in raw.get("explorers") or []
        if isinstance(e, dict) and isinstance(e.get("url"), str) and _URL_RE.fullmatch(e["url"])
    ][:10]
    features = [f["name"] for f in raw.get("features") or [] if isinstance(f, dict) and _text(f.get("name"), 40)]
    slip44 = raw.get("slip44")
    parent_raw = raw.get("parent")
    parent: dict[str, Any] | None = parent_raw if isinstance(parent_raw, dict) else None
    info_url = raw.get("infoURL") if isinstance(raw.get("infoURL"), str) and _URL_RE.fullmatch(raw["infoURL"]) else None
    extras: dict[str, Any] = {
        "title": _text(raw.get("title")),
        "info_url": info_url,
        "explorers": explorers,
        "network_id": raw.get("networkId") if isinstance(raw.get("networkId"), int) else None,
        "slip44": slip44 if isinstance(slip44, int) else None,
        "upstream_status": _text(raw.get("status"), 40),
        "parent": {"type": _text(parent.get("type"), 40), "chain": _text(parent.get("chain"), 60)} if parent else None,
        "listed_public_rpc_count": upstream_rpc_count,
        "public_rpc_note": "upstream public RPC endpoints are removed from the vendored copy and never used",
        "testnet_basis": "slip44 == 1 (SLIP-44 coin type shared by testnets)" if slip44 == 1 else "slip44 != 1",
    }
    return ChainRecord(
        chain_id=chain_id,
        name=name,
        short_name=_text(raw.get("shortName"), 60),
        chain_label=_text(raw.get("chain"), 60),
        native_currency_name=_text(currency.get("name"), 100),
        native_currency_symbol=_text(currency.get("symbol"), 20),
        native_currency_decimals=decimals if isinstance(decimals, int) and 0 <= decimals <= 36 else None,
        is_testnet=slip44 == 1,
        capabilities=sorted(set(features))[:20],
        extras=extras,
    )


class EthereumListsChainsProvider:
    provider_id = "ethereum_lists_chains"
    component_id = COMPONENT_ID

    def __init__(self, data_dir: Path) -> None:
        self._dir = data_dir

    def load(self) -> ChainDataSet:
        manifest_path = self._dir / "SOURCE.yaml"
        if not manifest_path.is_file():
            raise SentinelError(ErrorClass.NOT_CONFIGURED, f"chain data manifest missing: {manifest_path.name}")
        if not (self._dir / "LICENSE").is_file():
            raise SentinelError(ErrorClass.NOT_CONFIGURED, "upstream MIT LICENSE must be kept with the chain data")
        manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        commit = str(manifest.get("commit", ""))
        if not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise SentinelError(ErrorClass.INVALID_INPUT, "SOURCE.yaml must pin a 40-hex commit")
        files: dict[str, Any] = manifest.get("files") or {}
        on_disk = {p.name for p in self._dir.iterdir() if p.suffix == ".json"}
        unlisted = on_disk - set(files)
        if unlisted:
            raise SentinelError(ErrorClass.INVALID_INPUT, f"chain files not listed in SOURCE.yaml: {sorted(unlisted)}")
        records: list[ChainRecord] = []
        for name, entry in sorted(files.items()):
            if not isinstance(entry, dict) or not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sha256", ""))):
                raise SentinelError(ErrorClass.INVALID_INPUT, f"SOURCE.yaml: {name} needs a sha256 entry")
            path = self._dir / name
            data = path.read_bytes() if path.is_file() else b""
            if hashlib.sha256(data).hexdigest() != entry["sha256"]:
                raise SentinelError(ErrorClass.INVALID_INPUT, f"{name}: content does not match SOURCE.yaml hash")
            match = _FILE_RE.fullmatch(name)
            if match is None:
                continue  # LICENSE
            if len(data) > _MAX_FILE_BYTES:
                raise SentinelError(ErrorClass.INVALID_INPUT, f"{name}: larger than {_MAX_FILE_BYTES} bytes")
            raw = json.loads(data.decode("utf-8"))
            if not isinstance(raw, dict):
                raise SentinelError(ErrorClass.INVALID_INPUT, f"{name}: not a JSON object")
            rpc_count = entry.get("upstream_rpc_count")
            records.append(_record(int(match.group(1)), raw, rpc_count if isinstance(rpc_count, int) else 0))
        return ChainDataSet(revision=commit, records=records)
