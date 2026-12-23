"""Deterministic in-memory and distributed Redis circuit breakers for downstream MCP servers."""

import asyncio
import math
import time
import urllib.parse
from collections.abc import Awaitable, Callable
from enum import IntEnum
from typing import Any, Protocol, TypeVar, cast, runtime_checkable

import redis.asyncio as aioredis
from redis.exceptions import RedisError

from apps.gateway.rate_limit import validate_redis_url
from apps.shared.contracts import ErrorCode, GuardrailError
from apps.shared.telemetry import get_logger

T = TypeVar("T")
logger = get_logger(__name__)

_REDIS_CB_GET_STATE_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local recovery_ms = tonumber(ARGV[2])

local state = tonumber(redis.call('HGET', key, 'state') or '0')
local opened_at_ms = tonumber(redis.call('HGET', key, 'opened_at_ms') or '0')
if state == 2 and opened_at_ms > 0 and (now_ms - opened_at_ms) >= recovery_ms then
    return 1
end
return state
"""

_REDIS_CB_BEFORE_CALL_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local recovery_ms = tonumber(ARGV[2])
local half_open_max_calls = tonumber(ARGV[3])
local probe_timeout_ms = tonumber(ARGV[4])
local ttl_ms = tonumber(ARGV[5])

local state = tonumber(redis.call('HGET', key, 'state') or '0')
local opened_at_ms = tonumber(redis.call('HGET', key, 'opened_at_ms') or '0')
local in_flight = tonumber(redis.call('HGET', key, 'half_open_in_flight') or '0')
local started_ms = tonumber(redis.call('HGET', key, 'half_open_started_ms') or '0')

if state == 2 then
    if opened_at_ms > 0 and (now_ms - opened_at_ms) >= recovery_ms then
        state = 1
        in_flight = 0
        started_ms = 0
        redis.call('HSET', key, 'state', 1, 'half_open_in_flight', 0, 'half_open_started_ms', 0)
        redis.call('PEXPIRE', key, ttl_ms)
    else
        redis.call('PEXPIRE', key, ttl_ms)
        return {0, 2, 0}
    end
end

if state == 1 then
    if in_flight > 0 and started_ms > 0 and (now_ms - started_ms) >= probe_timeout_ms then
        in_flight = 0
        started_ms = 0
    end
    if in_flight >= half_open_max_calls then
        redis.call(
            'HSET',
            key,
            'half_open_in_flight', in_flight,
            'half_open_started_ms', started_ms
        )
        redis.call('PEXPIRE', key, ttl_ms)
        return {0, 1, 0}
    end
    in_flight = in_flight + 1
    redis.call(
        'HSET',
        key,
        'state', 1,
        'half_open_in_flight', in_flight,
        'half_open_started_ms', now_ms
    )
    redis.call('PEXPIRE', key, ttl_ms)
    return {1, 1, 1}
end

if redis.call('EXISTS', key) == 1 then
    redis.call('PEXPIRE', key, ttl_ms)
end
return {1, 0, 0}
"""

_REDIS_CB_ON_SUCCESS_LUA = """
local key = KEYS[1]
local ttl_ms = tonumber(ARGV[1])

redis.call(
    'HSET',
    key,
    'state', 0,
    'consecutive_failures', 0,
    'opened_at_ms', 0,
    'half_open_in_flight', 0,
    'half_open_started_ms', 0
)
redis.call('PEXPIRE', key, ttl_ms)
return 0
"""

_REDIS_CB_ON_FAILURE_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local failure_threshold = tonumber(ARGV[2])
local was_half_open = tonumber(ARGV[3])
local ttl_ms = tonumber(ARGV[4])

local state = tonumber(redis.call('HGET', key, 'state') or '0')
local failures = tonumber(redis.call('HGET', key, 'consecutive_failures') or '0')
local opened_at_ms = tonumber(redis.call('HGET', key, 'opened_at_ms') or '0')
local in_flight = tonumber(redis.call('HGET', key, 'half_open_in_flight') or '0')

if was_half_open == 1 or state == 1 then
    local next_in_flight = math.max(0, in_flight - 1)
    redis.call(
        'HSET',
        key,
        'state', 2,
        'opened_at_ms', now_ms,
        'consecutive_failures', failure_threshold,
        'half_open_in_flight', next_in_flight,
        'half_open_started_ms', 0
    )
    redis.call('PEXPIRE', key, ttl_ms)
    return 2
end

if state == 2 then
    local preserved_open = opened_at_ms > 0 and opened_at_ms or now_ms
    redis.call(
        'HSET',
        key,
        'state', 2,
        'opened_at_ms', preserved_open,
        'consecutive_failures', failure_threshold,
        'half_open_in_flight', 0,
        'half_open_started_ms', 0
    )
    redis.call('PEXPIRE', key, ttl_ms)
    return 2
end

failures = failures + 1
if failures >= failure_threshold then
    redis.call(
        'HSET',
        key,
        'state', 2,
        'consecutive_failures', failures,
        'opened_at_ms', now_ms,
        'half_open_in_flight', 0,
        'half_open_started_ms', 0
    )
    redis.call('PEXPIRE', key, ttl_ms)
    return 2
end

redis.call(
    'HSET',
    key,
    'state', 0,
    'consecutive_failures', failures,
    'opened_at_ms', 0,
    'half_open_in_flight', 0,
    'half_open_started_ms', 0
)
redis.call('PEXPIRE', key, ttl_ms)
return 0
"""


class CircuitState(IntEnum):
    """Circuit breaker states mapped to integer values for Prometheus metrics."""

    CLOSED = 0
    HALF_OPEN = 1
    OPEN = 2


@runtime_checkable
class AsyncCircuitBreaker(Protocol):
    """Protocol implemented by in-memory and distributed async circuit breakers."""

    @property
    def name(self) -> str:
        """Downstream server name protected by this circuit breaker."""
        ...

    @property
    def state(self) -> CircuitState:
        """Current (or last observed) circuit breaker state."""
        ...

    async def aget_state(self) -> CircuitState:
        """Asynchronously query authoritative circuit breaker state."""
        ...

    async def call(self, operation: Callable[[], Awaitable[T]]) -> T:
        """Execute an async downstream operation under circuit breaker protection."""
        ...

    async def aclose(self) -> None:
        """Release any resources owned by this circuit breaker."""
        ...


def create_shared_redis_client(redis_url: str) -> Any:
    """Create a validated async Redis client suitable for sharing across breakers."""
    validated = validate_redis_url(redis_url, backend_env_name="CIRCUIT_BREAKER_BACKEND")
    return aioredis.from_url(
        validated,
        decode_responses=True,
        socket_connect_timeout=2.0,
        socket_timeout=2.0,
    )


class CircuitBreaker:
    """Three-state (CLOSED, OPEN, HALF_OPEN) circuit breaker with injectable monotonic clock."""

    def __init__(
        self,
        name: str,
        *,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        half_open_max_calls: int = 1,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if half_open_max_calls < 1:
            raise ValueError("half_open_max_calls must be >= 1")
        self._name = name
        self.failure_threshold = failure_threshold
        self.recovery_timeout_seconds = recovery_timeout_seconds
        self.half_open_max_calls = half_open_max_calls
        self._clock = clock

        self._state = CircuitState.CLOSED
        self._consecutive_failures = 0
        self._opened_at: float | None = None
        self._half_open_in_flight = 0
        self._lock = asyncio.Lock()

    @property
    def name(self) -> str:
        """Return downstream server name."""
        return self._name

    @property
    def state(self) -> CircuitState:
        """Return current circuit breaker state (reflecting elapsed recovery timeout)."""
        if (
            self._state == CircuitState.OPEN
            and self._opened_at is not None
            and (self._clock() - self._opened_at) >= self.recovery_timeout_seconds
        ):
            return CircuitState.HALF_OPEN
        return self._state

    async def aget_state(self) -> CircuitState:
        """Return current circuit breaker state asynchronously."""
        return self.state

    async def _before_call(self) -> bool:
        """Validate whether a call may proceed; returns True if executing as a half-open probe."""
        async with self._lock:
            now = self._clock()
            if self._state == CircuitState.OPEN:
                if (
                    self._opened_at is not None
                    and (now - self._opened_at) >= self.recovery_timeout_seconds
                ):
                    self._state = CircuitState.HALF_OPEN
                    self._half_open_in_flight = 0
                else:
                    raise GuardrailError(
                        ErrorCode.DOWNSTREAM_ERROR,
                        f"Circuit breaker OPEN for downstream server '{self._name}'",
                        status_code=503,
                        details={"server": self._name, "state": CircuitState.OPEN.name},
                    )

            if self._state == CircuitState.HALF_OPEN:
                if self._half_open_in_flight >= self.half_open_max_calls:
                    raise GuardrailError(
                        ErrorCode.DOWNSTREAM_ERROR,
                        f"Circuit breaker HALF_OPEN probe limit reached for '{self._name}'",
                        status_code=503,
                        details={"server": self._name, "state": CircuitState.HALF_OPEN.name},
                    )
                self._half_open_in_flight += 1
                return True

            return False

    async def _on_success(self, was_half_open: bool) -> None:
        async with self._lock:
            self._consecutive_failures = 0
            if was_half_open or self._state == CircuitState.HALF_OPEN:
                self._half_open_in_flight = max(0, self._half_open_in_flight - 1)
            self._state = CircuitState.CLOSED
            self._opened_at = None

    async def _on_failure(self, was_half_open: bool) -> None:
        async with self._lock:
            now = self._clock()
            if was_half_open or self._state == CircuitState.HALF_OPEN:
                self._half_open_in_flight = max(0, self._half_open_in_flight - 1)
                self._state = CircuitState.OPEN
                self._opened_at = now
                self._consecutive_failures = self.failure_threshold
                return

            self._consecutive_failures += 1
            if self._consecutive_failures >= self.failure_threshold:
                self._state = CircuitState.OPEN
                self._opened_at = now

    async def call(self, operation: Callable[[], Awaitable[T]]) -> T:
        """Execute an async downstream operation under circuit breaker protection."""
        was_half_open = await self._before_call()
        try:
            result = await operation()
        except Exception:
            await self._on_failure(was_half_open)
            raise
        await self._on_success(was_half_open)
        return result

    async def aclose(self) -> None:
        """No-op shutdown hook satisfying AsyncCircuitBreaker."""
        return None


class RedisCircuitBreaker:
    """Atomic distributed Redis hash-backed circuit breaker with safe local fallback."""

    def __init__(
        self,
        name: str,
        *,
        redis_url: str | None = None,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        half_open_max_calls: int = 1,
        probe_timeout_seconds: float | None = None,
        key_prefix: str = "mcp_guardrail:cb",
        fail_closed: bool = False,
        client: Any | None = None,
        owns_client: bool | None = None,
        wall_clock: Callable[[], float] = time.time,
        fallback_clock: Callable[[], float] = time.monotonic,
        on_backend_error: Callable[[str], None] | None = None,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if half_open_max_calls < 1:
            raise ValueError("half_open_max_calls must be >= 1")
        if recovery_timeout_seconds <= 0:
            raise ValueError("recovery_timeout_seconds must be > 0")
        if probe_timeout_seconds is not None and probe_timeout_seconds <= 0:
            raise ValueError("probe_timeout_seconds must be > 0")

        self._name = name
        self.failure_threshold = failure_threshold
        self.recovery_timeout_seconds = recovery_timeout_seconds
        self.half_open_max_calls = half_open_max_calls
        self._recovery_timeout_ms = max(1, int(math.ceil(recovery_timeout_seconds * 1000)))
        self._ttl_ms = max(int(math.ceil(recovery_timeout_seconds * 1000)) * 10, 600_000)
        self._probe_timeout_ms = (
            max(1, int(math.ceil(probe_timeout_seconds * 1000)))
            if probe_timeout_seconds is not None
            else max(int(math.ceil(recovery_timeout_seconds * 1000)), 60_000)
        )
        clean_prefix = key_prefix.strip(":") or "mcp_guardrail:cb"
        self._key = f"{clean_prefix}:{urllib.parse.quote(name, safe='')}"
        self._fail_closed = fail_closed
        self._wall_clock = wall_clock
        self._on_backend_error = on_backend_error
        self._last_state: CircuitState = CircuitState.CLOSED
        self._local_fallback = CircuitBreaker(
            name=name,
            failure_threshold=failure_threshold,
            recovery_timeout_seconds=recovery_timeout_seconds,
            half_open_max_calls=half_open_max_calls,
            clock=fallback_clock,
        )

        if client is not None:
            self._redis_url: str | None = None
            self._client: Any | None = client
            self._owns_client = bool(owns_client) if owns_client is not None else False
        else:
            self._redis_url = validate_redis_url(
                redis_url, backend_env_name="CIRCUIT_BREAKER_BACKEND"
            )
            self._client = None
            self._owns_client = True if owns_client is None else bool(owns_client)

    @property
    def name(self) -> str:
        """Return downstream server name."""
        return self._name

    @property
    def state(self) -> CircuitState:
        """Return last observed circuit breaker state synchronously."""
        return self._last_state

    def _get_client(self) -> Any:
        if self._client is None:
            if not self._redis_url:
                raise ValueError("RedisCircuitBreaker has no configured redis_url or client")
            self._client = create_shared_redis_client(self._redis_url)
        return self._client

    def _now_ms(self) -> int:
        return int(self._wall_clock() * 1000)

    def _record_backend_error(self, exc: BaseException, *, phase: str) -> None:
        logger.warning(
            "redis_circuit_breaker_unavailable",
            server=self._name,
            phase=phase,
            fail_closed=self._fail_closed,
            error=str(exc),
        )
        if self._on_backend_error is not None:
            self._on_backend_error(self._name)

    async def aget_state(self) -> CircuitState:
        """Query authoritative circuit breaker state from Redis, handling backend errors safely."""
        try:
            raw_state = await self._get_client().eval(
                _REDIS_CB_GET_STATE_LUA,
                1,
                self._key,
                self._now_ms(),
                self._recovery_timeout_ms,
            )
            resolved = CircuitState(int(raw_state))
            self._last_state = resolved
            return resolved
        except (RedisError, OSError, TimeoutError, ValueError, TypeError) as exc:
            self._record_backend_error(exc, phase="get_state")
            if self._fail_closed:
                self._last_state = CircuitState.OPEN
            else:
                self._last_state = self._local_fallback.state
            return self._last_state

    async def _before_call(self) -> tuple[bool, bool]:
        """Acquire call permission; returns (was_half_open, used_local_before)."""
        now_ms = self._now_ms()
        try:
            raw_res = await self._get_client().eval(
                _REDIS_CB_BEFORE_CALL_LUA,
                1,
                self._key,
                now_ms,
                self._recovery_timeout_ms,
                self.half_open_max_calls,
                self._probe_timeout_ms,
                self._ttl_ms,
            )
            if not isinstance(raw_res, (list, tuple)) or len(raw_res) < 3:
                raise RedisError(f"Unexpected Lua before_call response: {raw_res!r}")
            allowed = int(raw_res[0]) == 1
            cur_state = CircuitState(int(raw_res[1]))
            was_half_open = int(raw_res[2]) == 1
        except (RedisError, OSError, TimeoutError, ValueError, TypeError) as exc:
            self._record_backend_error(exc, phase="before_call")
            if self._fail_closed:
                self._last_state = CircuitState.OPEN
                raise GuardrailError(
                    ErrorCode.DOWNSTREAM_ERROR,
                    f"Circuit breaker backend unavailable for downstream server '{self._name}'",
                    status_code=503,
                    details={
                        "server": self._name,
                        "state": CircuitState.OPEN.name,
                        "write_outcome": "not_sent",
                    },
                ) from exc
            try:
                was_half_open_local = await self._local_fallback._before_call()
            finally:
                self._last_state = self._local_fallback.state
            return was_half_open_local, True

        self._last_state = cur_state
        if not allowed:
            if cur_state == CircuitState.HALF_OPEN:
                msg = f"Circuit breaker HALF_OPEN probe limit reached for '{self._name}'"
            else:
                msg = f"Circuit breaker OPEN for downstream server '{self._name}'"
            raise GuardrailError(
                ErrorCode.DOWNSTREAM_ERROR,
                msg,
                status_code=503,
                details={"server": self._name, "state": cur_state.name},
            )
        return was_half_open, False

    async def _on_success(self, *, was_half_open: bool, used_local_before: bool) -> None:
        if used_local_before:
            await self._local_fallback._on_success(was_half_open)
            self._last_state = self._local_fallback.state
            return
        try:
            await self._get_client().eval(
                _REDIS_CB_ON_SUCCESS_LUA,
                1,
                self._key,
                self._ttl_ms,
            )
            self._last_state = CircuitState.CLOSED
        except (RedisError, OSError, TimeoutError) as exc:
            self._record_backend_error(exc, phase="on_success")
            await self._local_fallback._on_success(was_half_open)
            self._last_state = self._local_fallback.state

    async def _on_failure(self, *, was_half_open: bool, used_local_before: bool) -> None:
        if used_local_before:
            await self._local_fallback._on_failure(was_half_open)
            self._last_state = self._local_fallback.state
            return
        try:
            raw_state = await self._get_client().eval(
                _REDIS_CB_ON_FAILURE_LUA,
                1,
                self._key,
                self._now_ms(),
                self.failure_threshold,
                1 if was_half_open else 0,
                self._ttl_ms,
            )
            self._last_state = CircuitState(int(raw_state))
        except (RedisError, OSError, TimeoutError, ValueError, TypeError) as exc:
            self._record_backend_error(exc, phase="on_failure")
            await self._local_fallback._on_failure(was_half_open)
            self._last_state = self._local_fallback.state

    async def call(self, operation: Callable[[], Awaitable[T]]) -> T:
        """Execute an async downstream operation once under distributed circuit breaker control."""
        was_half_open, used_local_before = await self._before_call()
        try:
            result = await operation()
        except Exception:
            await self._on_failure(
                was_half_open=was_half_open,
                used_local_before=used_local_before,
            )
            raise
        await self._on_success(
            was_half_open=was_half_open,
            used_local_before=used_local_before,
        )
        return result

    async def aclose(self) -> None:
        """Close the underlying Redis client only when owned by this breaker instance."""
        if self._owns_client and self._client is not None:
            await cast(Any, self._client).aclose()
            self._client = None


def build_circuit_breaker(
    name: str,
    *,
    backend: str = "memory",
    failure_threshold: int = 5,
    recovery_timeout_seconds: float = 30.0,
    half_open_max_calls: int = 1,
    probe_timeout_seconds: float | None = None,
    redis_url: str | None = None,
    redis_client: Any | None = None,
    owns_redis_client: bool | None = None,
    fail_closed: bool = False,
    clock: Callable[[], float] = time.monotonic,
    wall_clock: Callable[[], float] = time.time,
    on_backend_error: Callable[[str], None] | None = None,
) -> AsyncCircuitBreaker:
    """Build an in-memory or distributed Redis circuit breaker."""
    normalized = backend.strip().lower()
    if normalized == "memory":
        return CircuitBreaker(
            name=name,
            failure_threshold=failure_threshold,
            recovery_timeout_seconds=recovery_timeout_seconds,
            half_open_max_calls=half_open_max_calls,
            clock=clock,
        )
    if normalized == "redis":
        return RedisCircuitBreaker(
            name=name,
            redis_url=redis_url,
            failure_threshold=failure_threshold,
            recovery_timeout_seconds=recovery_timeout_seconds,
            half_open_max_calls=half_open_max_calls,
            probe_timeout_seconds=probe_timeout_seconds,
            fail_closed=fail_closed,
            client=redis_client,
            owns_client=owns_redis_client,
            wall_clock=wall_clock,
            fallback_clock=clock,
            on_backend_error=on_backend_error,
        )
    raise ValueError(f"Unsupported CIRCUIT_BREAKER_BACKEND: {backend!r}")
