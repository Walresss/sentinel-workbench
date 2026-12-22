"""Structured JSON logging with correlation ids and secret redaction (ADR-023).

Redaction is applied to the final formatted line, so secrets are masked whatever field they end up in.
"""

from __future__ import annotations

import contextvars
import json
import logging
import re
import sys
import threading
from datetime import UTC, datetime
from typing import Any

correlation_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("correlation_id", default=None)
job_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("job_id", default=None)

_MASK = "***"
_known_secrets: set[str] = set()
_known_lock = threading.Lock()

# Patterns for credentials that may appear without being registered first.
_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*)(bearer\s+)?[^\s,;\"']+"), r"\1\2" + _MASK),
    (re.compile(r"(?i)(cookie\s*[:=]\s*)[^\r\n\"]+"), r"\1" + _MASK),
    (
        re.compile(r"(?i)((?:password|passwd|secret|token|api[_-]?key|csrf)[\"']?\s*[:=]\s*[\"']?)[^\s,;\"'&}]+"),
        r"\1" + _MASK,
    ),
    (re.compile(r"(?i)([a-z][a-z0-9+.-]*://[^:/@\s]+:)[^@\s]+@"), r"\1" + _MASK + "@"),  # URL userinfo
    (re.compile(r"(?i)([?&](?:api[_-]?key|apikey|key|token|access_token|secret)=)[^&\s]+"), r"\1" + _MASK),
)


def register_secret(value: str | None) -> None:
    """Register a concrete secret value so it is masked wherever it appears in logs."""
    if value and len(value) >= 6:
        with _known_lock:
            _known_secrets.add(value)


def redact(text: str) -> str:
    with _known_lock:
        known = sorted(_known_secrets, key=len, reverse=True)
    for secret in known:
        if secret in text:
            text = text.replace(secret, _MASK)
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


class JsonFormatter(logging.Formatter):
    _STD = frozenset(vars(logging.makeLogRecord({})).keys()) | {"message", "asctime"}

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "correlation_id": correlation_id_var.get(),
            "job_id": job_id_var.get(),
        }
        for key, value in record.__dict__.items():
            if key not in self._STD and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return redact(json.dumps(payload, default=str, ensure_ascii=False))


class PlainFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


def configure_logging(level: str = "INFO", *, json_output: bool = True) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        JsonFormatter() if json_output else PlainFormatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    )
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    # Library loggers that could echo connection details or request contents stay at WARNING.
    for noisy in ("psycopg", "psycopg.pool", "sqlalchemy.engine", "uvicorn.access", "anthropic", "httpx2", "httpcore2"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
