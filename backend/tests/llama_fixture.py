"""Synthetic DefiLlama responses for offline tests.

Every name, slug and figure here is invented for tests; none of it is DefiLlama data. Live behaviour is covered only
by tests/live/test_live_defillama.py, which is opt-in.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sentinel.providers.jsonrpc import HttpReply

CHAINS: list[dict[str, Any]] = [
    {"gecko_id": None, "tvl": 900_000_000.0, "tokenSymbol": "ETH", "cmcId": "1", "name": "Ethereum", "chainId": 1},
    {"gecko_id": None, "tvl": 300_000_000.0, "tokenSymbol": "X", "cmcId": None, "name": "Arbitrum", "chainId": 42161},
    {"gecko_id": None, "tvl": 50_000_000.0, "tokenSymbol": "Y", "cmcId": None, "name": "Optimism", "chainId": "10"},
    {"gecko_id": None, "tvl": 70_000_000.0, "tokenSymbol": "Z", "cmcId": None, "name": "NotEvm", "chainId": None},
]


def protocols(tag: str) -> list[dict[str, Any]]:
    return [
        {"id": "1", "name": f"Synthetic Lend {tag}", "slug": f"syn-lend-{tag}", "category": "Lending",
         "chains": ["Ethereum", "Arbitrum"], "tvl": 500_000_000.0, "chainTvls": {"Ethereum": 1.0}, "change_1d": 1.0},
        {"id": "2", "name": f"Synthetic Dex {tag}", "slug": f"syn-dex-{tag}", "category": "Dexs",
         "chains": ["Arbitrum"], "tvl": 20_000_000.0},
        {"id": "3", "name": f"Synthetic Small {tag}", "slug": f"syn-small-{tag}", "category": "Dexs",
         "chains": ["Ethereum"], "tvl": 10_000.0},
        {"id": "4", "name": f"Synthetic Exchange {tag}", "slug": f"syn-cex-{tag}", "category": "CEX",
         "chains": ["Ethereum"], "tvl": 9_000_000_000.0},
        {"id": "5", "name": f"Synthetic Other {tag}", "slug": f"syn-other-{tag}", "category": "Yield",
         "chains": ["NotEvm"], "tvl": 80_000_000.0},
        {"id": "6", "name": "Bad Slug", "slug": "Bad Slug!", "category": "Yield", "chains": ["Ethereum"], "tvl": 1e9},
        {"id": "7", "name": f"Synthetic Optimism {tag}", "slug": f"syn-op-{tag}", "category": "Yield",
         "chains": ["Optimism"], "tvl": 60_000_000.0},
    ]  # fmt: skip


def detail(slug: str) -> dict[str, Any]:
    return {
        "id": "1", "name": "Synthetic Lend", "category": "Lending", "chains": ["Ethereum", "Arbitrum"],
        "url": "https://synthetic.example.invalid", "currentChainTvls": {"Ethereum": 400.0, "Arbitrum": 100.0},
        "chainTvls": {"Ethereum": {"tvl": [{"date": 1, "totalLiquidityUSD": 1.0}]}}, "description": "synthetic",
    }  # fmt: skip


def ok(payload: Any) -> HttpReply:
    return HttpReply(200, {"content-type": "application/json"}, json.dumps(payload).encode())


@dataclass
class FakeLlama:
    """GetTransport serving synthetic replies; records every URL it was asked for."""

    tag: str = "t"
    script: dict[str, list[HttpReply | Exception]] = field(default_factory=dict)
    urls: list[str] = field(default_factory=list)
    user_agents: list[str] = field(default_factory=list)
    default: Callable[[str], HttpReply] | None = None

    def get(self, url: str, *, timeout: float, max_bytes: int, user_agent: str) -> HttpReply:
        self.urls.append(url)
        self.user_agents.append(user_agent)
        path = url.removeprefix("https://api.llama.fi")
        queued = self.script.get(path)
        if queued:
            reply = queued.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply
        if path == "/v2/chains":
            return ok(CHAINS)
        if path == "/protocols":
            return ok(protocols(self.tag))
        if path.startswith("/protocol/"):
            return ok(detail(path.removeprefix("/protocol/")))
        return HttpReply(404, {}, b"not found")
