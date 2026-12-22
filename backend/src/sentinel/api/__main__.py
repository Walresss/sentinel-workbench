"""``python -m sentinel.api`` — run the API with uvicorn on the configured host/port (127.0.0.1:8000 by default)."""

from __future__ import annotations

import uvicorn

from sentinel.core.config import get_settings


def main() -> None:
    settings = get_settings()
    uvicorn.run(
        "sentinel.api.app:create_app",
        factory=True,
        host=settings.api_host,
        port=settings.api_port,
        proxy_headers=False,
        server_header=False,
        log_config=None,  # our JSON logging is configured by create_app
    )


if __name__ == "__main__":
    main()
