"""In-process FIXTURE JSON-RPC chain for integration tests (127.0.0.1 only, standard library HTTP server).

It is a deterministic, synthetic chain: block hashes are derived from a random per-instance salt, logs and code are
whatever the test puts there. It exists so the real HTTP transport, indexer, checkpoints and reorg handling can be
exercised without any blockchain access. Nothing it serves is, or may be presented as, a real discovery.
"""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from sentinel.core.evm import keccak256


def _hex(value: bytes) -> str:
    return "0x" + value.hex()


def word(value: bytes | int) -> bytes:
    if isinstance(value, int):
        return value.to_bytes(32, "big")
    return b"\x00" * (32 - len(value)) + value


@dataclass
class FixtureLog:
    block: int
    address: bytes
    topics: list[bytes]
    data: bytes
    tx_hash: bytes
    log_index: int


@dataclass
class FixtureTx:
    block: int
    tx_hash: bytes
    sender: bytes
    to: bytes | None
    created: bytes | None


@dataclass
class Reply:
    status: int
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)


class FixtureChain:
    """A fake EVM chain behind a JSON-RPC endpoint."""

    def __init__(self, chain_id: int, *, head: int = 200, finalized: int | None = None) -> None:
        self.chain_id = chain_id
        self.head = head
        self.finalized = head if finalized is None else finalized
        self.salt = os.urandom(8)
        self.fork: dict[int, int] = {}  # block -> fork generation (a reorg bumps it)
        self.logs: list[FixtureLog] = []
        self.txs: list[FixtureTx] = []
        self.code: dict[bytes, bytes] = {}
        self.storage: dict[tuple[bytes, bytes], bytes] = {}  # (address, slot) -> 32-byte word
        self.calls: dict[tuple[bytes, bytes], bytes] = {}  # (to, selector) -> return data
        self.faults: list[Reply] = []
        self.methods: list[str] = []
        self.wrong_chain_id: int | None = None
        self.default_code = b""  # code returned for addresses without an explicit entry
        self.requests = 0
        self.scheduled: dict[int, Reply] = {}  # request number -> fault
        self._lock = threading.Lock()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    # --- lifecycle -------------------------------------------------------------------------------------------
    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host!s}:{port}/"

    def __enter__(self) -> FixtureChain:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()

    # --- chain content ---------------------------------------------------------------------------------------
    def block_hash(self, number: int) -> bytes:
        return keccak256(self.salt + number.to_bytes(8, "big") + self.fork.get(number, 0).to_bytes(4, "big"))

    def random_address(self) -> bytes:
        return os.urandom(20)

    def add_log(self, block: int, address: bytes, topics: list[bytes], data: bytes) -> FixtureLog:
        with self._lock:
            index = sum(1 for log in self.logs if log.block == block)
            log = FixtureLog(block, address, topics, data, os.urandom(32), index)
            self.logs.append(log)
            return log

    def add_deployment(self, block: int, sender: bytes) -> bytes:
        created = os.urandom(20)
        self.txs.append(FixtureTx(block, os.urandom(32), sender, None, created))
        self.code[created] = b"\x60\x80"
        return created

    def fail_request(self, nth_from_now: int, reply: Reply) -> None:
        """Make the n-th request from now (1 = the next one) fail with ``reply``."""
        with self._lock:
            self.scheduled[self.requests + nth_from_now] = reply

    def reorg(self, from_block: int, *, drop_logs: bool = True) -> None:
        """Replace every block >= from_block with a new branch (new hashes); optionally drop their logs."""
        with self._lock:
            for number in range(from_block, self.head + 1):
                self.fork[number] = self.fork.get(number, 0) + 1
            if drop_logs:
                self.logs = [log for log in self.logs if log.block < from_block]

    # --- JSON-RPC --------------------------------------------------------------------------------------------
    def _block_obj(self, number: int, full: bool) -> dict[str, Any] | None:
        if number < 0 or number > self.head:
            return None
        txs: list[Any] = [t for t in self.txs if t.block == number]
        return {
            "number": hex(number),
            "hash": _hex(self.block_hash(number)),
            "parentHash": _hex(self.block_hash(number - 1)) if number else "0x" + "00" * 32,
            "transactions": [
                {"hash": _hex(t.tx_hash), "from": _hex(t.sender), "to": _hex(t.to) if t.to else None}
                if full
                else _hex(t.tx_hash)
                for t in txs
            ],
        }

    def _resolve(self, tag: str) -> int:
        if tag in ("finalized", "safe"):
            return self.finalized
        if tag in ("latest", "pending"):
            return self.head
        return int(tag, 16)

    def dispatch(self, method: str, params: list[Any]) -> Any:
        self.methods.append(method)
        if method == "eth_chainId":
            return hex(self.wrong_chain_id or self.chain_id)
        if method == "eth_blockNumber":
            return hex(self.head)
        if method == "eth_getBlockByNumber":
            return self._block_obj(self._resolve(params[0]), bool(params[1]))
        if method == "eth_getLogs":
            spec = params[0]
            start, end = int(spec["fromBlock"], 16), int(spec["toBlock"], 16)
            addresses = {bytes.fromhex(a[2:]) for a in spec.get("address") or []}
            topic0 = {bytes.fromhex(t[2:]) for t in (spec.get("topics") or [[]])[0]}
            return [
                {
                    "address": _hex(log.address),
                    "topics": [_hex(t) for t in log.topics],
                    "data": _hex(log.data),
                    "blockNumber": hex(log.block),
                    "blockHash": _hex(self.block_hash(log.block)),
                    "transactionHash": _hex(log.tx_hash),
                    "logIndex": hex(log.log_index),
                    "removed": False,
                }
                for log in self.logs
                if start <= log.block <= end
                and (not addresses or log.address in addresses)
                and (not topic0 or (log.topics and log.topics[0] in topic0))
            ]
        if method == "eth_getCode":
            return _hex(self.code.get(bytes.fromhex(params[0][2:].lower()), self.default_code))
        if method == "eth_getStorageAt":
            address, slot = bytes.fromhex(params[0][2:].lower()), bytes.fromhex(params[1][2:])
            return _hex(self.storage.get((address, slot), b"\x00" * 32))
        if method == "eth_call":
            to = bytes.fromhex(params[0]["to"][2:].lower())
            data = bytes.fromhex(params[0]["data"][2:])
            if (to, data[:4]) not in self.calls:
                raise ValueError("execution reverted")
            return _hex(self.calls[(to, data[:4])])
        if method == "eth_getTransactionReceipt":
            tx_hash = bytes.fromhex(params[0][2:])
            tx = next((t for t in self.txs if t.tx_hash == tx_hash), None)
            if tx is None:
                return None
            return {"status": "0x1", "contractAddress": _hex(tx.created) if tx.created else None}
        raise KeyError(method)

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        chain = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:  # keep test output quiet
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                request = json.loads(self.rfile.read(length))
                with chain._lock:
                    chain.requests += 1
                    fault = chain.scheduled.pop(chain.requests, None)
                    if fault is None and chain.faults:
                        fault = chain.faults.pop(0)
                if fault is not None:
                    chain.methods.append(f"fault:{fault.status}")
                    self._send(fault.status, fault.body, fault.headers)
                    return
                try:
                    result = chain.dispatch(request["method"], request.get("params") or [])
                    body = {"jsonrpc": "2.0", "id": request["id"], "result": result}
                except KeyError:
                    body = {"jsonrpc": "2.0", "id": request["id"], "error": {"code": -32601, "message": "not found"}}
                except ValueError as exc:
                    body = {"jsonrpc": "2.0", "id": request["id"], "error": {"code": 3, "message": str(exc)}}
                self._send(200, json.dumps(body).encode(), {"Content-Type": "application/json"})

            def _send(self, status: int, body: bytes, headers: dict[str, str]) -> None:
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return Handler
