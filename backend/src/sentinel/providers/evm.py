"""EVM chain-data provider over JSON-RPC: ``RpcProvider`` + ``OnchainLogsProvider``.

``open_evm_provider`` is the only way to obtain one: it evaluates the compliance policy for the provider's component
first and resolves the endpoint secret only when the policy allows it (a blocked provider never reads its secret).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from pydantic import SecretStr
from sqlalchemy.orm import Session, sessionmaker

from sentinel.compliance.gate import resolve_gated_secret
from sentinel.compliance.policy import PolicyEngine, UsageMode
from sentinel.core.config import Settings
from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.evm import Address, hex_to_bytes, hex_to_int, to_checksum
from sentinel.db.models import ProviderConfig
from sentinel.providers.jsonrpc import DbAccounting, JsonRpcClient, Transport
from sentinel.secrets import SecretProvider

Finality = Literal["finalized", "safe", "depth"]


@dataclass(frozen=True)
class BlockRef:
    number: int
    hash: bytes


@dataclass(frozen=True)
class LogRecord:
    address: bytes
    topics: list[bytes]
    data: bytes
    block_number: int
    block_hash: bytes
    tx_hash: bytes
    log_index: int
    removed: bool


def _hex(value: bytes) -> str:
    return "0x" + value.hex()


class EvmRpc:
    def __init__(
        self,
        client: JsonRpcClient,
        *,
        chain_id: int,
        component_id: str,
        finality: Finality = "finalized",
        confirmations: int = 64,
        max_log_range: int = 2000,
        max_log_age: int | None = None,
    ) -> None:
        self.client = client
        self.chain_id = chain_id
        self.component_id = component_id
        self.provider_id = client.provider_id
        self._finality = finality
        self._confirmations = confirmations
        self.max_log_range = max_log_range
        self.max_log_age = max_log_age  # oldest servable log, in blocks before the finalized block (None = no limit)

    def verify_chain_id(self) -> None:
        reported = hex_to_int(self.client.call("eth_chainId", []))
        if reported != self.chain_id:
            raise SentinelError(
                ErrorClass.PERMANENT,
                f"provider {self.provider_id} serves chain {reported}, configured for {self.chain_id}",
            )

    def block_number(self) -> int:
        return hex_to_int(self.client.call("eth_blockNumber", []))

    def _block(self, tag: str, full: bool = False) -> dict[str, Any]:
        block = self.client.call("eth_getBlockByNumber", [tag, full])
        if not isinstance(block, dict) or "hash" not in block or "number" not in block:
            raise SentinelError(ErrorClass.INVALID_RESPONSE, f"block {tag} not available from provider")
        return block

    def block(self, number: int) -> BlockRef:
        raw = self._block(hex(number))
        ref = BlockRef(hex_to_int(raw["number"]), hex_to_bytes(raw["hash"], length=32))
        if ref.number != number:
            raise SentinelError(ErrorClass.INVALID_RESPONSE, "provider returned a different block number")
        return ref

    def finalized_block(self) -> BlockRef:
        if self._finality == "depth":
            target = self.block_number() - self._confirmations
            if target < 0:
                raise SentinelError(ErrorClass.TRANSIENT, "chain shorter than the confirmation depth")
            return self.block(target)
        raw = self._block(self._finality)
        return BlockRef(hex_to_int(raw["number"]), hex_to_bytes(raw["hash"], length=32))

    def block_with_transactions(self, number: int) -> dict[str, Any]:
        return self._block(hex(number), full=True)

    def receipt(self, tx_hash: bytes) -> dict[str, Any] | None:
        result = self.client.call("eth_getTransactionReceipt", [_hex(tx_hash)])
        return result if isinstance(result, dict) else None

    def get_logs(self, addresses: list[bytes], topic0s: list[bytes], from_block: int, to_block: int) -> list[LogRecord]:
        if to_block < from_block or to_block - from_block + 1 > self.max_log_range:
            raise SentinelError(ErrorClass.INVALID_INPUT, f"log range must be 1..{self.max_log_range} blocks")
        params = {
            "fromBlock": hex(from_block),
            "toBlock": hex(to_block),
            "address": [_hex(a) for a in addresses],
            "topics": [[_hex(t) for t in topic0s]],
        }
        raw = self.client.call("eth_getLogs", [params])
        if not isinstance(raw, list):
            raise SentinelError(ErrorClass.INVALID_RESPONSE, "eth_getLogs did not return a list")
        logs: list[LogRecord] = []
        for item in raw:
            if not isinstance(item, dict):
                raise SentinelError(ErrorClass.INVALID_RESPONSE, "malformed log entry")
            logs.append(
                LogRecord(
                    address=hex_to_bytes(item["address"], length=20),
                    topics=[hex_to_bytes(t, length=32) for t in item.get("topics") or []],
                    data=hex_to_bytes(item.get("data") or "0x"),
                    block_number=hex_to_int(item["blockNumber"]),
                    block_hash=hex_to_bytes(item["blockHash"], length=32),
                    tx_hash=hex_to_bytes(item["transactionHash"], length=32),
                    log_index=hex_to_int(item["logIndex"]),
                    removed=bool(item.get("removed", False)),
                )
            )
        for log in logs:
            if not from_block <= log.block_number <= to_block:
                raise SentinelError(ErrorClass.INVALID_RESPONSE, "provider returned a log outside the requested range")
        return logs

    def get_code(self, address: bytes, block: int) -> bytes:
        return hex_to_bytes(self.client.call("eth_getCode", [to_checksum(address), hex(block)]))

    def get_storage_at(self, address: bytes, slot: bytes, block: int) -> bytes:
        """One 32-byte storage word (read-only ``eth_getStorageAt``) at a pinned block."""
        value = self.client.call("eth_getStorageAt", [to_checksum(address), _hex(slot), hex(block)])
        raw = hex_to_bytes(value)
        if len(raw) > 32:
            raise SentinelError(ErrorClass.INVALID_RESPONSE, "eth_getStorageAt returned more than 32 bytes")
        return raw.rjust(32, b"\x00")

    def call_view(self, address: Address, selector: bytes, args: bytes, block: int) -> bytes:
        payload = {"to": to_checksum(address), "data": _hex(selector + args)}
        return hex_to_bytes(self.client.call("eth_call", [payload, hex(block)]))


def open_evm_provider(
    session: Session,
    factory: sessionmaker[Session],
    row: ProviderConfig,
    *,
    settings: Settings,
    secrets: SecretProvider,
    usage_mode: UsageMode,
    allowed_call_selectors: frozenset[bytes] = frozenset(),
    max_calls: int | None = None,
    transport: Transport | None = None,
) -> EvmRpc:
    if row.adapter != "jsonrpc" or row.chain_id is None:
        raise SentinelError(ErrorClass.INVALID_INPUT, f"provider {row.id} is not a JSON-RPC chain provider")
    if not row.enabled:
        raise SentinelError(ErrorClass.NOT_CONFIGURED, f"provider {row.id} is disabled by the operator")
    url: SecretStr
    if row.url_secret_ref:
        url = resolve_gated_secret(
            PolicyEngine(session),
            secrets,
            component_id=row.component_id,
            secret_ref=row.url_secret_ref,
            usage_mode=usage_mode,
            purpose="fetch",
        )
    elif row.base_url:
        PolicyEngine(session).require(row.component_id, usage_mode, "fetch")
        url = SecretStr(row.base_url)
    else:
        raise SentinelError(ErrorClass.NOT_CONFIGURED, f"provider {row.id} has no endpoint")
    options = row.options or {}
    client = JsonRpcClient(
        provider_id=row.id,
        url=url,
        accounting=DbAccounting(
            factory, component_id=row.component_id, usage_mode=usage_mode, daily_quota=row.daily_quota
        ),
        timeout_s=row.timeout_ms / 1000,
        max_response_bytes=row.max_response_bytes,
        rate_limit_per_sec=float(row.rate_limit_per_sec),
        user_agent=settings.rpc_user_agent,
        allowed_call_selectors=allowed_call_selectors,
        max_calls=max_calls,
        transport=transport,
    )
    finality = options.get("finality", "finalized")
    if finality not in ("finalized", "safe", "depth"):
        raise SentinelError(ErrorClass.INVALID_INPUT, f"provider {row.id}: unknown finality {finality!r}")
    return EvmRpc(
        client,
        chain_id=row.chain_id,
        component_id=row.component_id,
        finality=finality,
        confirmations=int(options.get("confirmations", 64)),
        max_log_range=int(options.get("max_log_range", 2000)),
        max_log_age=int(options["max_log_age_blocks"]) if options.get("max_log_age_blocks") else None,
    )
