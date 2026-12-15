"""Deterministic per-(tenant_id, principal_sub) sliding-window rate limiter."""

import asyncio
import time
from collections import defaultdict, deque
from collections.abc import Callable

from apps.shared.contracts import ErrorCode, GuardrailError


class RateLimiter:
    """Sliding-window in-memory rate limiter keyed by (tenant_id, principal_sub)."""

    def __init__(
        self,
        *,
        limit: int = 60,
        window_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._limit = limit
        self._window_seconds = window_seconds
        self._clock = clock
        self._events: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    async def check_or_raise(self, tenant_id: str, principal_sub: str) -> None:
        """Record a request if under the sliding-window limit, else raise RATE_LIMITED."""
        if self._limit <= 0:
            raise GuardrailError(
                ErrorCode.RATE_LIMITED,
                "Rate limit exceeded (limit=0)",
                status_code=429,
                details={"retry_after_seconds": self._window_seconds},
            )

        key = (tenant_id, principal_sub)
        async with self._lock:
            now = self._clock()
            cutoff = now - self._window_seconds
            bucket = self._events[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self._limit:
                retry_after = max(0.0, round(bucket[0] + self._window_seconds - now, 3))
                raise GuardrailError(
                    ErrorCode.RATE_LIMITED,
                    f"Rate limit of {self._limit} requests/{self._window_seconds}s exceeded",
                    status_code=429,
                    details={"retry_after_seconds": retry_after},
                )

            bucket.append(now)

    async def remaining(self, tenant_id: str, principal_sub: str) -> int:
        """Return remaining requests in the current sliding window."""
        if self._limit <= 0:
            return 0
        key = (tenant_id, principal_sub)
        async with self._lock:
            now = self._clock()
            cutoff = now - self._window_seconds
            bucket = self._events[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            return max(0, self._limit - len(bucket))
