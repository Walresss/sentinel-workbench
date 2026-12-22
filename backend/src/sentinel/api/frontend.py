"""Serves the built user interface from the same origin as the API (ADR-016, ADR-043).

Same origin means: the session cookie stays ``SameSite=Strict`` and no CORS rule exists. The interface is static; it
gets its data only from ``/api/v1`` and holds no permission of its own. The content security policy allows scripts and
styles from this origin only, so text from contracts, tools or people cannot become code.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Response
from fastapi.responses import FileResponse
from starlette.exceptions import HTTPException
from starlette.staticfiles import StaticFiles

CONTENT_SECURITY_POLICY = "; ".join(
    (
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "connect-src 'self'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    )
)
_API_PREFIXES = ("api/", "assets/")


def install(app: FastAPI, dist: Path) -> bool:
    """Nothing is installed if the interface has not been built."""
    index = dist / "index.html"
    if not index.is_file():
        return False
    if (dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def page(path: str) -> Response:
        """Every page of the interface is the same document; the browser shows the view for the path."""
        if path.startswith(_API_PREFIXES) or path == "api":
            raise HTTPException(status_code=404, detail="Not Found")
        if path == "favicon.svg" and (dist / path).is_file():
            return FileResponse(dist / path, media_type="image/svg+xml")
        headers = {"Content-Security-Policy": CONTENT_SECURITY_POLICY, "Cache-Control": "no-cache"}
        return FileResponse(index, media_type="text/html; charset=utf-8", headers=headers)

    return True
