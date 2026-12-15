"""Deterministic circuit breaker for downstream MCP tool servers."""

import asyncio
import time
from collections.abc import Awaitable, Callable
from enum import IntEnum
from typing import TypeVar

from apps.shared.contracts import ErrorCode, GuardrailError

T = TypeVar("T")


class CircuitState(IntEnum):
    """Circuit breaker states mapped to integer values for Prometheus metrics."""

    CLOSED = 0
    HALF_OPEN = 1
    OPEN = 2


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
        self.name = name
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
    def state(self) -> CircuitState:
        """Return current circuit breaker state (reflecting elapsed recovery timeout)."""
        if (
            self._state == CircuitState.OPEN
            and self._opened_at is not None
            and (self._clock() - self._opened_at) >= self.recovery_timeout_seconds
        ):
            return CircuitState.HALF_OPEN
        return self._state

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
                        f"Circuit breaker OPEN for downstream server '{self.name}'",
                        status_code=503,
                        details={"server": self.name, "state": CircuitState.OPEN.name},
                    )

            if self._state == CircuitState.HALF_OPEN:
                if self._half_open_in_flight >= self.half_open_max_calls:
                    raise GuardrailError(
                        ErrorCode.DOWNSTREAM_ERROR,
                        f"Circuit breaker HALF_OPEN probe limit reached for '{self.name}'",
                        status_code=503,
                        details={"server": self.name, "state": CircuitState.HALF_OPEN.name},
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
