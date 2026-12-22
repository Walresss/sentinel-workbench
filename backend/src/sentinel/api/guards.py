"""Checks that run before any route: who the request is addressed to and how large it may be (ADR-044)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import urlsplit

from fastapi import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from sentinel.contracts.sources import MAX_TOTAL_BYTES

MAX_BODY_BYTES = 2 * 1024 * 1024
# A source bundle travels as JSON text, where line breaks and quotes take more room than in the file.
MAX_SOURCE_BODY_BYTES = MAX_TOTAL_BYTES * 2
_SOURCE_UPLOAD = re.compile(r"/api/v1/contracts/[^/]+/sources")
_LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})


def allowed_hosts(api_host: str, extra: Iterable[str]) -> frozenset[str]:
    return _LOOPBACK | {api_host.lower()} | {name.lower() for name in extra}


def host_is_allowed(header: str | None, allowed: frozenset[str]) -> bool:
    """Refuses pages of other sites that let their own name point to this machine (DNS rebinding)."""
    try:
        name = urlsplit(f"//{header}").hostname if header else None
    except ValueError:
        return False
    return name in allowed


def body_limit(path: str) -> int:
    return MAX_SOURCE_BODY_BYTES if _SOURCE_UPLOAD.fullmatch(path) else MAX_BODY_BYTES


class BodyLimit:
    """Stops reading a request body at the limit, whether or not the client announced its size."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        limit, seen = body_limit(scope["path"]), 0

        async def limited() -> Message:
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > limit:
                    raise HTTPException(413, f"the request body is larger than {limit} bytes")
            return message

        await self._app(scope, limited, send)
