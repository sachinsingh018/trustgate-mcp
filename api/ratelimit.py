"""Thread-safe in-memory sliding-window rate limiter and FastAPI dependency."""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable
from typing import Any

from fastapi import HTTPException, Request


class SlidingWindowLimiter:
    """Allows at most `limit` hits per key inside the trailing `window_s` seconds."""

    def __init__(self, limit: int = 60, window_s: float = 60.0) -> None:
        if limit < 1:
            raise ValueError("limit must be >= 1")
        if window_s <= 0:
            raise ValueError("window_s must be > 0")
        self.limit = limit
        self.window_s = window_s
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str) -> bool:
        """Record one hit for `key`; False when the key is already over the limit."""
        now = time.monotonic()
        cutoff = now - self.window_s
        with self._lock:
            bucket = self._hits.get(key)
            if bucket is None:
                bucket = deque()
                self._hits[key] = bucket
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.limit:
                return False
            bucket.append(now)
            return True


def rate_limit(group: str) -> Callable[[Request], None]:
    """Build a dependency enforcing the app limiter per client host for `group`."""

    def dependency(request: Request) -> None:
        limiter: Any = getattr(request.app.state, "rate_limiter", None)
        if limiter is None:
            limiter = SlidingWindowLimiter()
            request.app.state.rate_limiter = limiter
        host = request.client.host if request.client is not None else "unknown"
        if not limiter.hit(f"{host}|{group}"):
            retry_after = str(int(getattr(limiter, "window_s", 60.0)))
            raise HTTPException(
                status_code=429,
                detail="rate limit exceeded",
                headers={"Retry-After": retry_after},
            )

    return dependency
