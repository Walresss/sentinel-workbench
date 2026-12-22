"""In-process fixed-window rate limiter.

Protection strategy: per-client request budget on every request, a stricter per-IP budget on
login, plus account lockout after repeated failures (auth.service). The limiter lives in process memory, which is
correct for the single-process Windows development API; a multi-process or multi-host deployment needs a shared
limiter (database- or proxy-based) (KL-039).
"""

from __future__ import annotations

import threading
import time


class FixedWindowLimiter:
    def __init__(self, window_seconds: float = 60.0, max_keys: int = 50_000) -> None:
        self._window = window_seconds
        self._max_keys = max_keys
        self._lock = threading.Lock()
        self._counts: dict[str, tuple[int, int]] = {}  # key -> (window index, count)

    def hit(self, key: str, limit: int) -> float | None:
        """Count one request. Returns None if allowed, else seconds until the window resets."""
        now = time.monotonic()
        window = int(now // self._window)
        with self._lock:
            if len(self._counts) > self._max_keys:
                self._counts = {k: v for k, v in self._counts.items() if v[0] == window}
            current_window, count = self._counts.get(key, (window, 0))
            if current_window != window:
                count = 0
            count += 1
            self._counts[key] = (window, count)
        if count > limit:
            return (window + 1) * self._window - now
        return None

    def reset(self) -> None:
        with self._lock:
            self._counts.clear()
