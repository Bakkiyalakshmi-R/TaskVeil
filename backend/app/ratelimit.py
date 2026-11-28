"""Small in-memory sliding-window limiter (free, dependency-free). Per-process only: fine for a single-instance demo."""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from app.errors import AppError

_lock = threading.Lock()
_hits: dict[str, deque[float]] = defaultdict(deque)


def check(key: str, limit: int, window_s: int = 60) -> None:
    now = time.monotonic()
    with _lock:
        q = _hits[key]
        while q and now - q[0] > window_s:
            q.popleft()
        if len(q) >= limit:
            raise AppError(429, "rate_limited", "Too many requests. Please slow down and retry shortly.")
        q.append(now)
        if len(_hits) > 5000:  # bound memory: drop idle keys
            for k in [k for k, v in _hits.items() if not v or now - v[-1] > window_s]:
                _hits.pop(k, None)


def reset() -> None:
    with _lock:
        _hits.clear()
