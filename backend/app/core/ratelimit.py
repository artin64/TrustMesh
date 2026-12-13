"""In-process sliding-window rate limiter.

Counters are per process. Behind several workers/instances the reverse proxy
limit (nginx ``limit_req``) is the shared first line; account lock-out is
stored in the database and is therefore global.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Callable


class SlidingWindowLimiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window_seconds: float) -> tuple[bool, float]:
        """Register an attempt. Returns (allowed, retry_after_seconds)."""
        now = self._clock()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] >= window_seconds:
                q.popleft()
            if len(q) >= limit:
                return False, max(window_seconds - (now - q[0]), 0.0)
            q.append(now)
            if len(self._hits) > 20000:
                self._prune(now, window_seconds)
            return True, 0.0

    def _prune(self, now: float, window: float) -> None:
        for k in [k for k, q in self._hits.items() if not q or now - q[-1] >= window]:
            del self._hits[k]

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
