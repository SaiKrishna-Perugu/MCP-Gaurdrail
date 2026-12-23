"""Deterministic per-(tenant_id, principal_sub) sliding-window rate limiters."""

import asyncio
import math
import time
import urllib.parse
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from typing import Any, Protocol, cast, runtime_checkable

import redis.asyncio as aioredis
from redis.exceptions import RedisError

from apps.shared.config import GatewaySettings
from apps.shared.contracts import ErrorCode, GuardrailError
from apps.shared.telemetry import get_logger

logger = get_logger(__name__)

_REDIS_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local cutoff = now_ms - window_ms

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
if count >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_ms = window_ms
    if oldest[2] ~= nil then
        retry_ms = math.max(0, math.floor(tonumber(oldest[2]) + window_ms - now_ms))
    end
    return {0, count, retry_ms}
end

redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms)
return {1, limit - count - 1, 0}
"""


@runtime_checkable
class AsyncRateLimiter(Protocol):
    """Protocol implemented by in-memory and distributed async rate limiters."""

    async def check_and_consume(self, tenant_id: str, principal_sub: str) -> int:
        """Consume one request slot if under the limit and return remaining quota."""
        ...

    async def check_or_raise(self, tenant_id: str, principal_sub: str) -> None:
        """Record a request if under the limit, else raise GuardrailError(RATE_LIMITED)."""
        ...

    async def aclose(self) -> None:
        """Release any underlying backend connections owned by this limiter."""
        ...


@runtime_checkable
class _RedisEvalClient(Protocol):
    """Minimal async Redis client protocol required by RedisRateLimiter."""

    async def eval(self, script: str, numkeys: int, *keys_and_args: Any) -> Any:
        """Execute a Lua script atomically against Redis."""
        ...

    async def aclose(self) -> None:
        """Close underlying Redis connection pool."""
        ...


def validate_redis_url(
    redis_url: str | None,
    *,
    backend_env_name: str = "RATE_LIMIT_BACKEND",
) -> str:
    """Validate that a Redis URL is present and uses redis:// or rediss:// with a hostname."""
    if not redis_url or not redis_url.strip():
        raise ValueError(f"REDIS_URL must be configured when {backend_env_name}='redis'")
    cleaned = redis_url.strip()
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme.lower() not in {"redis", "rediss"} or not parsed.hostname:
        raise ValueError("REDIS_URL must use redis:// or rediss:// scheme with a valid hostname")
    return cleaned


_validate_redis_url = validate_redis_url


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

    def check(self, tenant_id: str, principal_sub: str) -> int:
        """Synchronously check and consume one slot, returning remaining quota or raising 429."""
        if self._limit <= 0:
            raise GuardrailError(
                ErrorCode.RATE_LIMITED,
                "Rate limit exceeded (limit=0)",
                status_code=429,
                details={"retry_after_seconds": self._window_seconds},
            )

        key = (tenant_id, principal_sub)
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
        return max(0, self._limit - len(bucket))

    async def check_and_consume(self, tenant_id: str, principal_sub: str) -> int:
        """Consume one request slot if under the sliding-window limit and return remaining."""
        async with self._lock:
            return self.check(tenant_id, principal_sub)

    async def check_or_raise(self, tenant_id: str, principal_sub: str) -> None:
        """Record a request if under the sliding-window limit, else raise RATE_LIMITED."""
        await self.check_and_consume(tenant_id, principal_sub)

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

    async def aclose(self) -> None:
        """No-op shutdown hook satisfying AsyncRateLimiter."""
        return None


class RedisRateLimiter:
    """Atomic distributed Redis sorted-set sliding-window rate limiter."""

    def __init__(
        self,
        *,
        redis_url: str | None = None,
        limit: int = 60,
        window_seconds: float = 60.0,
        key_prefix: str = "mcp_guardrail:ratelimit",
        fail_closed: bool = True,
        client: _RedisEvalClient | None = None,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self._limit = limit
        self._window_seconds = window_seconds
        self._key_prefix = key_prefix.strip(":") or "mcp_guardrail:ratelimit"
        self._fail_closed = fail_closed
        self._wall_clock = wall_clock
        if client is not None:
            self._redis_url: str | None = None
            self._client: _RedisEvalClient | None = client
            self._owns_client = False
        else:
            self._redis_url = validate_redis_url(redis_url, backend_env_name="RATE_LIMIT_BACKEND")
            self._client = None
            self._owns_client = True

    def _build_key(self, tenant_id: str, principal_sub: str) -> str:
        safe_tenant = urllib.parse.quote(tenant_id, safe="")
        safe_sub = urllib.parse.quote(principal_sub, safe="")
        return f"{self._key_prefix}:{safe_tenant}:{safe_sub}"

    def _get_client(self) -> _RedisEvalClient:
        if self._client is None:
            if not self._redis_url:
                raise ValueError("RedisRateLimiter has no configured redis_url or client")
            self._client = cast(
                _RedisEvalClient,
                aioredis.from_url(
                    self._redis_url,
                    decode_responses=True,
                    socket_connect_timeout=2.0,
                    socket_timeout=2.0,
                ),
            )
        return self._client

    async def check_and_consume(self, tenant_id: str, principal_sub: str) -> int:
        """Atomically evaluate and consume a sliding-window slot in Redis."""
        if self._limit <= 0:
            raise GuardrailError(
                ErrorCode.RATE_LIMITED,
                "Rate limit exceeded (limit=0)",
                status_code=429,
                details={"retry_after_seconds": self._window_seconds},
            )

        key = self._build_key(tenant_id, principal_sub)
        now_ms = int(self._wall_clock() * 1000)
        window_ms = max(1, int(math.ceil(self._window_seconds * 1000)))
        member = f"{now_ms}:{uuid.uuid4().hex}"

        try:
            client = self._get_client()
            raw_res = await client.eval(
                _REDIS_SLIDING_WINDOW_LUA,
                1,
                key,
                now_ms,
                window_ms,
                self._limit,
                member,
            )
        except (RedisError, OSError, TimeoutError) as exc:
            if self._fail_closed:
                raise GuardrailError(
                    ErrorCode.DOWNSTREAM_ERROR,
                    "Rate limiter backend unavailable",
                    status_code=503,
                ) from exc
            logger.warning(
                "redis_rate_limiter_unavailable_fail_open",
                tenant_id=tenant_id,
                principal_sub=principal_sub,
                error=str(exc),
            )
            return self._limit

        if not isinstance(raw_res, (list, tuple)) or len(raw_res) < 3:
            if self._fail_closed:
                raise GuardrailError(
                    ErrorCode.DOWNSTREAM_ERROR,
                    "Rate limiter backend unavailable",
                    status_code=503,
                )
            return self._limit

        allowed = int(raw_res[0])
        value = int(raw_res[1])
        retry_ms = int(raw_res[2])

        if allowed == 0:
            retry_after = max(0.0, round(retry_ms / 1000.0, 3))
            raise GuardrailError(
                ErrorCode.RATE_LIMITED,
                f"Rate limit of {self._limit} requests/{self._window_seconds}s exceeded",
                status_code=429,
                details={"retry_after_seconds": retry_after},
            )

        return max(0, value)

    async def check_or_raise(self, tenant_id: str, principal_sub: str) -> None:
        """Record a request if under the sliding-window limit, else raise RATE_LIMITED."""
        await self.check_and_consume(tenant_id, principal_sub)

    async def ping(self) -> bool:
        """Check Redis connectivity using PING, returning False on transport/Redis errors."""
        try:
            client = cast(Any, self._get_client())
            return bool(await client.ping())
        except (RedisError, OSError, TimeoutError):
            return False

    async def aclose(self) -> None:
        """Close the Redis client only if created and owned by this instance."""
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None


def build_rate_limiter(
    settings: GatewaySettings,
    *,
    limit: int,
    monotonic_clock: Callable[[], float] = time.monotonic,
) -> AsyncRateLimiter:
    """Build the configured in-memory or distributed Redis sliding-window rate limiter."""
    backend = settings.RATE_LIMIT_BACKEND.strip().lower()
    if backend == "memory":
        return RateLimiter(limit=limit, clock=monotonic_clock)
    if backend == "redis":
        return RedisRateLimiter(
            redis_url=settings.REDIS_URL,
            limit=limit,
            fail_closed=settings.RATE_LIMIT_FAIL_CLOSED,
        )
    raise ValueError(f"Unsupported RATE_LIMIT_BACKEND: {settings.RATE_LIMIT_BACKEND!r}")
