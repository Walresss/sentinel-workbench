"""Etherscan API V2: published contract source on every chain that Etherscan serves (Basescan included), and the events
of one contract.

Documentation read 2026-12-22 (docs.etherscan.io): one host, one key and ``chainid`` for the chain. The source endpoint
is part of the free plan on all chains, although other endpoints on Base are not. Free plan: 3 calls per second,
100,000 per day, personal and non-commercial use, no bulk copies, no AI training, attribution.

- Two read-only endpoints: ``getsourcecode`` and ``getLogs``. Events are shown to the operator and not stored; they are
  what Etherscan says, not on-chain evidence of our own.
- The key travels in the query string because Etherscan accepts it nowhere else; it is a SecretStr here and appears in
  no error, log line or database row.
- Etherscan does not say whether a match is exact, so a snapshot is recorded as a partial match.
- Everything in the answer is untrusted data. Proxy information is Etherscan's claim, not on-chain evidence.
"""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

from pydantic import SecretStr
from sqlalchemy.orm import Session, sessionmaker

from sentinel.compliance.policy import UsageMode
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import hex_to_bytes, to_checksum
from sentinel.db.models import ProviderConfig
from sentinel.providers.defillama import GetTransport
from sentinel.providers.rest import RestClient, json_object, open_rest
from sentinel.providers.sourcify import VerifiedContract
from sentinel.secrets import SecretProvider

BASE_URL = "https://api.etherscan.io/v2/api"
KEY_RE = re.compile(r"[A-Za-z0-9]{20,64}")
_VERSION_RE = re.compile(r"v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.\-+]{1,80})?")
_UP_RE = re.compile(r"(?:\.\./)*")
_MAX_UP = 8
_NAME = "Etherscan"
EVENT_PAGE = 1000  # the most that Etherscan returns at once
MAX_EVENT_PAGES = 5


@dataclass(frozen=True)
class Event:
    block_number: int
    timestamp: int
    tx_hash: bytes
    log_index: int
    topics: list[bytes]
    data: bytes


def public_url(chain_id: int, address: bytes) -> str:
    query = {
        "chainid": chain_id, "module": "contract", "action": "getsourcecode", "address": to_checksum(address),
    }  # fmt: skip
    return f"{BASE_URL}?{urlencode(query)}"


class EtherscanClient:
    def __init__(self, rest: RestClient, key: SecretStr) -> None:
        if not KEY_RE.fullmatch(key.get_secret_value()):
            raise SentinelError(ErrorClass.NOT_CONFIGURED, "the stored Etherscan key does not look like one")
        self._rest = rest
        self._key = key

    def lookup(self, chain_id: int, address: bytes) -> VerifiedContract | None:
        """Published source, or ``None`` when nobody has published it for this address."""
        return self._rest.get(
            f"{public_url(chain_id, address)}&{urlencode({'apikey': self._key.get_secret_value()})}",
            label=f"getsourcecode {chain_id}/{to_checksum(address)}",
            parse=_answer,
        )

    def events(self, chain_id: int, address: bytes, topic0: bytes, to_block: int) -> list[Event]:
        """Every event of one kind that one contract has written, oldest first. Never a part of them: a contract with
        more than the page limit is an error."""
        found: list[Event] = []
        for page in range(1, MAX_EVENT_PAGES + 1):
            query = {
                "chainid": chain_id, "module": "logs", "action": "getLogs", "address": to_checksum(address),
                "topic0": "0x" + topic0.hex(), "fromBlock": 0, "toBlock": to_block, "page": page, "offset": EVENT_PAGE,
                "apikey": self._key.get_secret_value(),
            }  # fmt: skip
            events = self._rest.get(
                f"{BASE_URL}?{urlencode(query)}",
                label=f"getLogs {chain_id}/{to_checksum(address)} page {page}",
                parse=lambda body: _events(body, address, topic0),
            )
            if events is None:
                raise SentinelError(ErrorClass.INVALID_RESPONSE, "Etherscan has no event endpoint at this address")
            found += events
            if len(events) < EVENT_PAGE:
                return found
        raise SentinelError(ErrorClass.INVALID_INPUT, f"more than {MAX_EVENT_PAGES * EVENT_PAGE} events")


def open_etherscan(
    session: Session,
    factory: sessionmaker[Session],
    row: ProviderConfig,
    *,
    settings: Settings,
    secrets: SecretProvider,
    usage_mode: UsageMode,
    max_calls: int,
    transport: GetTransport | None = None,
) -> EtherscanClient:
    """The licence policy decides before the key is read."""
    rest = open_rest(
        session, factory, row, name=_NAME, settings=settings, usage_mode=usage_mode, max_calls=max_calls,
        transport=transport,
    )  # fmt: skip
    key = secrets.get(row.url_secret_ref) if row.url_secret_ref else None
    if key is None:
        raise SentinelError(ErrorClass.AUTH_FAILED, "no Etherscan API key is stored")
    return EtherscanClient(rest, key)


def _events(body: bytes, address: bytes, topic0: bytes) -> list[Event]:
    data = json_object(body, _NAME)
    result = data.get("result")
    if not isinstance(result, list):
        _raise_failure(result if isinstance(result, str) else "")
        raise SentinelError(ErrorClass.INVALID_RESPONSE, "Etherscan answered without events")
    if str(data.get("status")) != "1" and (result or "no records found" not in str(data.get("message")).lower()):
        raise SentinelError(ErrorClass.INVALID_RESPONSE, "Etherscan answered with an error")
    events = []
    for item in result:
        try:
            topics = [hex_to_bytes(t, length=32) for t in item["topics"]]
            if hex_to_bytes(item["address"], length=20) != address or topics[0] != topic0:
                raise ValueError("another contract or event")
            events.append(
                Event(
                    block_number=_number(item["blockNumber"]),
                    timestamp=_number(item["timeStamp"]),
                    tx_hash=hex_to_bytes(item["transactionHash"], length=32),
                    log_index=_number(item["logIndex"]),
                    topics=topics,
                    data=hex_to_bytes(item["data"]),
                )
            )
        except (KeyError, IndexError, TypeError, ValueError, AttributeError, SentinelError):
            raise SentinelError(ErrorClass.INVALID_RESPONSE, "Etherscan answered with a malformed event") from None
    return events


def _number(value: str) -> int:
    return 0 if value == "0x" else int(value, 16)  # Etherscan writes zero as an empty number


def _answer(body: bytes) -> VerifiedContract | None:
    data = json_object(body, _NAME)
    result = data.get("result")
    if str(data.get("status")) != "1" or not isinstance(result, list):
        _raise_failure(result if isinstance(result, str) else "")
        return None
    item = result[0] if result else None
    if not isinstance(item, dict):
        raise SentinelError(ErrorClass.INVALID_RESPONSE, "Etherscan answered without a contract")
    source = item.get("SourceCode")
    return _contract(item, source) if isinstance(source, str) and source.strip() else None


def _raise_failure(message: str) -> None:
    """Raises unless the source is just not published. Etherscan reports errors with HTTP 200.

    Its words are matched, never repeated: they could contain the key.
    """
    text = message.lower()
    if "not verified" in text:
        return
    if "rate limit" in text or "limit reached" in text:
        raise SentinelError(ErrorClass.RATE_LIMITED, "Etherscan rate limit reached")
    if "api key" in text or "apikey" in text:
        raise SentinelError(ErrorClass.AUTH_FAILED, "Etherscan did not accept the API key")
    if "not supported for this chain" in text or "chainid" in text:
        raise SentinelError(ErrorClass.INVALID_INPUT, "Etherscan does not serve this chain with this plan")
    if "timeout" in text:
        raise SentinelError(ErrorClass.TRANSIENT, "Etherscan timed out")
    raise SentinelError(ErrorClass.INVALID_RESPONSE, "Etherscan answered with an error")


def _contract(item: dict[str, Any], source: str) -> VerifiedContract:
    compiler = _text(item, "CompilerVersion")
    vyper = compiler.lower().startswith("vyper")
    version = compiler.partition(":")[2] if vyper else compiler
    path, _, name = _text(item, "ContractName").rpartition(":")
    name = name if re.fullmatch(r"[A-Za-z_]\w{0,127}", name) else ""
    file_name = path or _text(item, "ContractFileName")
    sources, settings, language = _sources(source, file_name or f"{name or 'Contract'}{'.vy' if vyper else '.sol'}")
    if settings is None:
        settings = _settings(item, next(iter(sources)))
    sources, settings, file_name = _below_one_root(sources, settings, file_name)
    return VerifiedContract(
        match="match",
        language=language or ("Vyper" if vyper else "Solidity"),
        compiler_version=version if _VERSION_RE.fullmatch(version) else None,
        compiler_settings={k: v for k, v in settings.items() if k != "outputSelection"},
        contract_name=name or None,
        fully_qualified_name=f"{file_name}:{name}" if name and file_name in sources else None,
        sources=sources,
        abi=_abi(item.get("ABI")),
        proxy=_proxy(item),
    )


def _text(item: dict[str, Any], key: str) -> str:
    value = item.get(key)
    return value.strip()[:400] if isinstance(value, str) else ""


def _sources(source: str, file_name: str) -> tuple[dict[str, str], dict[str, Any] | None, str | None]:
    """Three shapes exist: plain text, a map of files, and a standard JSON input wrapped in a second pair of braces."""
    text = source.strip()
    if not text.startswith("{"):
        return {file_name: source}, None, None
    data = json_object((text[1:-1] if text.startswith("{{") else text).encode(), "Etherscan source")
    entries = data.get("sources") if isinstance(data.get("sources"), dict) else data
    assert isinstance(entries, dict)
    files = {
        str(path): entry["content"]
        for path, entry in entries.items()
        if isinstance(entry, dict) and isinstance(entry.get("content"), str)
    }
    if not files:
        raise SentinelError(ErrorClass.INVALID_RESPONSE, "Etherscan source has no readable file")
    settings = data.get("settings")
    language = data.get("language")
    return files, settings if isinstance(settings, dict) else None, language if isinstance(language, str) else None


def _below_one_root(
    sources: dict[str, str], settings: dict[str, Any], file_name: str
) -> tuple[dict[str, str], dict[str, Any], str]:
    """Projects that keep shared code next to their own folder publish names such as ``../../shared/A.sol``. All names
    move down by the same number of folders, so relative imports still meet and no name points outside the bundle."""
    up = max(len(_UP_RE.match(path)[0]) // 3 for path in sources)  # type: ignore[index]  # the pattern always matches
    if not 0 < up <= _MAX_UP:
        return sources, settings, file_name  # nothing to do, or left as it is for the path check to refuse
    base = "/".join(["_project"] * up)

    def move(path: str) -> str:
        # An absolute name stays absolute: the path check refuses it.
        return path if path.startswith("/") else posixpath.normpath(f"{base}/{path}") + "/" * path.endswith("/")

    moved = {move(path): text for path, text in sources.items()}
    if len(moved) != len(sources):
        raise SentinelError(ErrorClass.INVALID_RESPONSE, "Etherscan source has two files with one name")
    settings = dict(settings)
    if isinstance(remappings := settings.get("remappings"), list):
        settings["remappings"] = [
            f"{prefix}={move(target)}" if isinstance(entry, str) and target else entry
            for entry in remappings
            for prefix, _, target in [str(entry).partition("=")]
        ]
    if isinstance(libraries := settings.get("libraries"), dict):
        settings["libraries"] = {move(path): value for path, value in libraries.items() if path}
    return moved, settings, move(file_name)


def _settings(item: dict[str, Any], first_file: str) -> dict[str, Any]:
    settings: dict[str, Any] = {"optimizer": {"enabled": _text(item, "OptimizationUsed") == "1"}}
    if (runs := _text(item, "Runs")).isdigit():
        settings["optimizer"]["runs"] = int(runs)
    evm = _text(item, "EVMVersion")
    if evm and evm.lower() != "default":
        settings["evmVersion"] = evm.lower()
    libraries = {
        name.strip(): "0x" + address.strip().removeprefix("0x")
        for name, _, address in (part.partition(":") for part in _text(item, "Library").split(";"))
        if re.fullmatch(r"(0x)?[0-9a-fA-F]{40}", address.strip())
    }
    if libraries:
        settings["libraries"] = {first_file: libraries}
    return settings


def _abi(raw: Any) -> list[Any] | None:
    try:
        abi = json.loads(raw) if isinstance(raw, str) else None
    except (ValueError, RecursionError):
        return None  # Etherscan puts a sentence here when it has no ABI
    return abi if isinstance(abi, list) else None


def _proxy(item: dict[str, Any]) -> dict[str, Any] | None:
    target = _text(item, "Implementation")
    if _text(item, "Proxy") in ("", "0") or not re.fullmatch(r"0x(?!0{40})[0-9a-fA-F]{40}", target):
        return None
    return {"isProxy": True, "proxyType": None, "implementations": [{"address": target.lower()}]}
