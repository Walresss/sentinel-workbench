"""CoinGecko public API without a key: the token address of one listed coin (terms of 2025-09-05, read 2026-12-22).

Asked only when DefiLlama names a CoinGecko id but no address. One endpoint, prices and descriptions switched off;
only the contract address on the wanted chain is kept. Requests without a key share a limit per internet address, so
the default is one request every ten seconds. Attribution: "Powered by CoinGecko".
"""

from __future__ import annotations

import re

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.providers.rest import RestClient, json_object

BASE_URL = "https://api.coingecko.com/api/v3"
ATTRIBUTION = "Powered by CoinGecko (coingecko.com). Unverified third-party metadata."
PLATFORMS = {1: "ethereum", 8453: "base"}  # asset platform ids, as the API returned them on 2026-12-22
_ID_RE = re.compile(r"[a-z0-9][a-z0-9._\-]{0,99}")
_QUIET = "localization=false&tickers=false&market_data=false&community_data=false&developer_data=false"


class CoinGeckoClient:
    def __init__(self, rest: RestClient) -> None:
        self._rest = rest

    def token_address(self, coin_id: str, chain_id: int) -> str | None:
        platform = PLATFORMS.get(chain_id)
        if platform is None:
            return None
        if not _ID_RE.fullmatch(coin_id):
            raise SentinelError(ErrorClass.INVALID_INPUT, "not a CoinGecko coin id")

        def address(body: bytes) -> str:
            platforms = json_object(body, "CoinGecko").get("platforms")
            value = platforms.get(platform) if isinstance(platforms, dict) else None
            return value if isinstance(value, str) else ""

        return self._rest.get(f"{BASE_URL}/coins/{coin_id}?{_QUIET}", label=f"/coins/{coin_id}", parse=address) or None
