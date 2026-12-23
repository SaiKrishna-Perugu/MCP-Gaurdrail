"""Unit tests for in-memory and distributed Redis circuit breakers."""

import asyncio
from typing import Any

import pytest
from redis.exceptions import RedisError

from apps.gateway.circuit_breaker import (
    _REDIS_CB_BEFORE_CALL_LUA,
    _REDIS_CB_GET_STATE_LUA,
    _REDIS_CB_ON_FAILURE_LUA,
    _REDIS_CB_ON_SUCCESS_LUA,
    AsyncCircuitBreaker,
    CircuitBreaker,
    CircuitState,
    RedisCircuitBreaker,
    build_circuit_breaker,
    create_shared_redis_client,
)
from apps.gateway.downstream.client import DownstreamClientManager
from apps.gateway.downstream.registry import DownstreamServerConfig
from apps.gateway.metrics import GatewayMetrics
from apps.shared.contracts import ErrorCode, GuardrailError


class _FakeClock:
    def __init__(self, now: float = 1700000000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _FakeRedisHashClient:
    """In-memory hash fake faithfully mirroring RedisCircuitBreaker Lua script semantics."""

    def __init__(
        self,
        *,
        fail_on_scripts: set[str] | None = None,
        fail_with: BaseException | None = None,
        ping_result: bool = True,
        ping_error: BaseException | None = None,
    ) -> None:
        self.hashes: dict[str, dict[str, int]] = {}
        self.ttls_ms: dict[str, int] = {}
        self.fail_on_scripts = fail_on_scripts or set()
        self.fail_with = fail_with
        self.ping_result = ping_result
        self.ping_error = ping_error
        self.close_calls = 0

    def _maybe_fail(self, script: str) -> None:
        if self.fail_with is None:
            return
        if not self.fail_on_scripts or script in self.fail_on_scripts:
            raise self.fail_with

    async def ping(self) -> bool:
        if self.ping_error is not None:
            raise self.ping_error
        return self.ping_result

    async def eval(self, script: str, numkeys: int, *keys_and_args: Any) -> Any:
        assert numkeys == 1
        key = str(keys_and_args[0])

        if script == _REDIS_CB_GET_STATE_LUA:
            self._maybe_fail("get_state")
            now_ms = int(keys_and_args[1])
            recovery_ms = int(keys_and_args[2])
            h = self.hashes.get(key, {})
            state = int(h.get("state", 0))
            opened_at_ms = int(h.get("opened_at_ms", 0))
            if state == 2 and opened_at_ms > 0 and (now_ms - opened_at_ms) >= recovery_ms:
                return 1
            return state

        if script == _REDIS_CB_BEFORE_CALL_LUA:
            self._maybe_fail("before_call")
            now_ms = int(keys_and_args[1])
            recovery_ms = int(keys_and_args[2])
            half_open_max_calls = int(keys_and_args[3])
            probe_timeout_ms = int(keys_and_args[4])
            ttl_ms = int(keys_and_args[5])

            h = self.hashes.setdefault(key, {})
            state = int(h.get("state", 0))
            opened_at_ms = int(h.get("opened_at_ms", 0))
            in_flight = int(h.get("half_open_in_flight", 0))
            started_ms = int(h.get("half_open_started_ms", 0))

            if state == 2:
                if opened_at_ms > 0 and (now_ms - opened_at_ms) >= recovery_ms:
                    state = 1
                    in_flight = 0
                    started_ms = 0
                    h["state"] = 1
                    h["half_open_in_flight"] = 0
                    h["half_open_started_ms"] = 0
                    self.ttls_ms[key] = ttl_ms
                else:
                    self.ttls_ms[key] = ttl_ms
                    return [0, 2, 0]

            if state == 1:
                if in_flight > 0 and started_ms > 0 and (now_ms - started_ms) >= probe_timeout_ms:
                    in_flight = 0
                    started_ms = 0
                if in_flight >= half_open_max_calls:
                    h["half_open_in_flight"] = in_flight
                    h["half_open_started_ms"] = started_ms
                    self.ttls_ms[key] = ttl_ms
                    return [0, 1, 0]
                in_flight += 1
                h["state"] = 1
                h["half_open_in_flight"] = in_flight
                h["half_open_started_ms"] = now_ms
                self.ttls_ms[key] = ttl_ms
                return [1, 1, 1]

            if h:
                self.ttls_ms[key] = ttl_ms
            else:
                self.hashes.pop(key, None)
            return [1, 0, 0]

        if script == _REDIS_CB_ON_SUCCESS_LUA:
            self._maybe_fail("on_success")
            ttl_ms = int(keys_and_args[1])
            self.hashes[key] = {
                "state": 0,
                "consecutive_failures": 0,
                "opened_at_ms": 0,
                "half_open_in_flight": 0,
                "half_open_started_ms": 0,
            }
            self.ttls_ms[key] = ttl_ms
            return 0

        if script == _REDIS_CB_ON_FAILURE_LUA:
            self._maybe_fail("on_failure")
            now_ms = int(keys_and_args[1])
            failure_threshold = int(keys_and_args[2])
            was_half_open = int(keys_and_args[3])
            ttl_ms = int(keys_and_args[4])

            h = self.hashes.setdefault(key, {})
            state = int(h.get("state", 0))
            failures = int(h.get("consecutive_failures", 0))
            opened_at_ms = int(h.get("opened_at_ms", 0))
            in_flight = int(h.get("half_open_in_flight", 0))

            if was_half_open == 1 or state == 1:
                h.update(
                    {
                        "state": 2,
                        "opened_at_ms": now_ms,
                        "consecutive_failures": failure_threshold,
                        "half_open_in_flight": max(0, in_flight - 1),
                        "half_open_started_ms": 0,
                    }
                )
                self.ttls_ms[key] = ttl_ms
                return 2

            if state == 2:
                h.update(
                    {
                        "state": 2,
                        "opened_at_ms": opened_at_ms if opened_at_ms > 0 else now_ms,
                        "consecutive_failures": failure_threshold,
                        "half_open_in_flight": 0,
                        "half_open_started_ms": 0,
                    }
                )
                self.ttls_ms[key] = ttl_ms
                return 2

            failures += 1
            if failures >= failure_threshold:
                h.update(
                    {
                        "state": 2,
                        "consecutive_failures": failures,
                        "opened_at_ms": now_ms,
                        "half_open_in_flight": 0,
                        "half_open_started_ms": 0,
                    }
                )
                self.ttls_ms[key] = ttl_ms
                return 2

            h.update(
                {
                    "state": 0,
                    "consecutive_failures": failures,
                    "opened_at_ms": 0,
                    "half_open_in_flight": 0,
                    "half_open_started_ms": 0,
                }
            )
            self.ttls_ms[key] = ttl_ms
            return 0

        raise AssertionError(f"Unexpected Lua script: {script}")

    async def aclose(self) -> None:
        self.close_calls += 1


async def test_in_memory_circuit_breaker_protocol_and_transitions() -> None:
    clock = _FakeClock(100.0)
    cb = CircuitBreaker(
        "logs",
        failure_threshold=2,
        recovery_timeout_seconds=10.0,
        half_open_max_calls=1,
        clock=clock,
    )
    assert isinstance(cb, AsyncCircuitBreaker)
    assert cb.name == "logs"
    assert await cb.aget_state() == CircuitState.CLOSED

    async def _fail() -> str:
        raise RuntimeError("boom")

    async def _ok() -> str:
        return "ok"

    with pytest.raises(RuntimeError):
        await cb.call(_fail)
    assert cb.state == CircuitState.CLOSED

    with pytest.raises(RuntimeError):
        await cb.call(_fail)
    assert await cb.aget_state() == CircuitState.OPEN

    with pytest.raises(GuardrailError) as open_exc:
        await cb.call(_ok)
    assert open_exc.value.status_code == 503
    assert open_exc.value.details == {"server": "logs", "state": "OPEN"}

    clock.advance(10.0)
    assert await cb.aget_state() == CircuitState.HALF_OPEN
    assert await cb.call(_ok) == "ok"
    assert await cb.aget_state() == CircuitState.CLOSED
    await cb.aclose()


async def test_redis_circuit_breaker_shared_two_replica_state_and_half_open_limit() -> None:
    wall = _FakeClock(1700000000.0)
    fake_redis = _FakeRedisHashClient()

    gw1 = RedisCircuitBreaker(
        "github",
        failure_threshold=2,
        recovery_timeout_seconds=30.0,
        half_open_max_calls=1,
        client=fake_redis,
        wall_clock=wall,
    )
    gw2 = RedisCircuitBreaker(
        "github",
        failure_threshold=2,
        recovery_timeout_seconds=30.0,
        half_open_max_calls=1,
        client=fake_redis,
        wall_clock=wall,
    )
    assert isinstance(gw1, AsyncCircuitBreaker)

    async def _fail() -> None:
        raise RuntimeError("downstream error")

    # Failure 1 on replica 1, failure 2 on replica 2 -> OPEN across both
    with pytest.raises(RuntimeError):
        await gw1.call(_fail)
    assert await gw2.aget_state() == CircuitState.CLOSED

    with pytest.raises(RuntimeError):
        await gw2.call(_fail)
    assert await gw1.aget_state() == CircuitState.OPEN
    assert gw1.state == CircuitState.OPEN
    assert fake_redis.ttls_ms["mcp_guardrail:cb:github"] >= 600_000

    # Fast-fail on replica 1 while OPEN
    with pytest.raises(GuardrailError) as open_exc:
        await gw1.call(lambda: asyncio.sleep(0))
    assert open_exc.value.code == ErrorCode.DOWNSTREAM_ERROR
    assert open_exc.value.status_code == 503
    assert open_exc.value.details == {"server": "github", "state": "OPEN"}

    # Advance past recovery timeout -> global HALF_OPEN with 1 probe slot across replicas
    wall.advance(30.0)
    assert await gw1.aget_state() == CircuitState.HALF_OPEN

    probe_entered = asyncio.Event()
    release_probe = asyncio.Event()

    async def _slow_probe() -> str:
        probe_entered.set()
        await release_probe.wait()
        return "recovered"

    probe_task = asyncio.create_task(gw1.call(_slow_probe))
    await probe_entered.wait()

    # Replica 2 sees global HALF_OPEN probe limit reached -> 503
    with pytest.raises(GuardrailError) as ho_exc:
        await gw2.call(lambda: asyncio.sleep(0))
    assert ho_exc.value.status_code == 503
    assert ho_exc.value.details == {"server": "github", "state": "HALF_OPEN"}

    release_probe.set()
    assert await probe_task == "recovered"
    assert await gw2.aget_state() == CircuitState.CLOSED
    assert await gw1.aget_state() == CircuitState.CLOSED


async def test_redis_circuit_breaker_crashed_probe_reclamation_and_late_failure() -> None:
    wall = _FakeClock(1700001000.0)
    fake_redis = _FakeRedisHashClient()

    gw1 = RedisCircuitBreaker(
        "logs",
        failure_threshold=1,
        recovery_timeout_seconds=10.0,
        half_open_max_calls=1,
        probe_timeout_seconds=5.0,
        client=fake_redis,
        wall_clock=wall,
    )
    gw2 = RedisCircuitBreaker(
        "logs",
        failure_threshold=1,
        recovery_timeout_seconds=10.0,
        half_open_max_calls=1,
        probe_timeout_seconds=5.0,
        client=fake_redis,
        wall_clock=wall,
    )

    # Open circuit
    with pytest.raises(RuntimeError):
        await gw1.call(_raise_runtime)
    opened_at = fake_redis.hashes["mcp_guardrail:cb:logs"]["opened_at_ms"]

    # Late failure from an in-flight CLOSED call must NOT extend opened_at_ms
    wall.advance(4.0)
    await gw2._on_failure(was_half_open=False, used_local_before=False)
    assert fake_redis.hashes["mcp_guardrail:cb:logs"]["opened_at_ms"] == opened_at

    # Advance remaining 6s (total 10s since original open) -> HALF_OPEN
    wall.advance(6.0)
    assert await gw2.aget_state() == CircuitState.HALF_OPEN

    # Simulate crashed replica 1 acquiring HALF_OPEN probe and never calling on_success/on_failure
    was_ho, used_local = await gw1._before_call()
    assert was_ho is True
    assert used_local is False

    # Before probe_timeout_seconds (5s), replica 2 is blocked
    wall.advance(2.0)
    with pytest.raises(GuardrailError) as blocked_exc:
        await gw2.call(_return_ok)
    assert blocked_exc.value.details == {"server": "logs", "state": "HALF_OPEN"}

    # After probe_timeout_seconds (total 5s), replica 2 reclaims the crashed slot and closes circuit
    wall.advance(3.0)
    assert await gw2.call(_return_ok) == "ok"
    assert await gw1.aget_state() == CircuitState.CLOSED


async def _raise_runtime() -> str:
    raise RuntimeError("boom")


async def _return_ok() -> str:
    return "ok"


async def test_redis_circuit_breaker_fail_open_fallback_without_double_execution() -> None:
    mono = _FakeClock(50.0)
    wall = _FakeClock(1700002000.0)
    errors: list[str] = []

    # 1. Fail-open on before_call error delegates to local fallback and executes operation ONCE
    failing_before = _FakeRedisHashClient(
        fail_on_scripts={"before_call"},
        fail_with=RedisError("redis down"),
    )
    cb_open = RedisCircuitBreaker(
        "runbooks",
        failure_threshold=2,
        recovery_timeout_seconds=10.0,
        fail_closed=False,
        client=failing_before,
        wall_clock=wall,
        fallback_clock=mono,
        on_backend_error=errors.append,
    )

    call_count = 0

    async def _fail_once() -> str:
        nonlocal call_count
        call_count += 1
        raise RuntimeError("downstream error")

    with pytest.raises(RuntimeError):
        await cb_open.call(_fail_once)
    with pytest.raises(RuntimeError):
        await cb_open.call(_fail_once)
    assert call_count == 2
    assert errors == ["runbooks", "runbooks"]
    assert cb_open.state == CircuitState.OPEN

    # Local fallback OPEN blocks 3rd call without executing operation
    with pytest.raises(GuardrailError) as local_open_exc:
        await cb_open.call(_fail_once)
    assert local_open_exc.value.status_code == 503
    assert call_count == 2

    # 2. Redis succeeds in before_call, fails in on_success / on_failure -> NEVER re-runs operation
    failing_post = _FakeRedisHashClient(
        fail_on_scripts={"on_success", "on_failure"},
        fail_with=TimeoutError("redis write timeout"),
    )
    post_errors: list[str] = []
    cb_post = RedisCircuitBreaker(
        "github",
        failure_threshold=2,
        fail_closed=False,
        client=failing_post,
        wall_clock=wall,
        fallback_clock=mono,
        on_backend_error=post_errors.append,
    )
    ok_runs = 0

    async def _succeed_once() -> str:
        nonlocal ok_runs
        ok_runs += 1
        return "done"

    assert await cb_post.call(_succeed_once) == "done"
    assert ok_runs == 1
    assert post_errors == ["github"]

    fail_runs = 0

    async def _boom_once() -> str:
        nonlocal fail_runs
        fail_runs += 1
        raise RuntimeError("downstream 500")

    with pytest.raises(RuntimeError, match="downstream 500"):
        await cb_post.call(_boom_once)
    assert fail_runs == 1
    assert post_errors == ["github", "github"]


async def test_redis_circuit_breaker_fail_closed_url_validation_and_client_ownership(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    failing = _FakeRedisHashClient(
        fail_on_scripts={"before_call", "get_state"},
        fail_with=OSError("connection refused"),
    )
    errors: list[str] = []
    cb_closed = RedisCircuitBreaker(
        "logs",
        fail_closed=True,
        client=failing,
        on_backend_error=errors.append,
    )

    executed = False

    async def _should_not_run() -> str:
        nonlocal executed
        executed = True
        return "nope"

    with pytest.raises(GuardrailError) as exc:
        await cb_closed.call(_should_not_run)
    assert executed is False
    assert exc.value.code == ErrorCode.DOWNSTREAM_ERROR
    assert exc.value.status_code == 503
    assert exc.value.details["write_outcome"] == "not_sent"
    assert errors == ["logs"]
    assert await cb_closed.aget_state() == CircuitState.OPEN

    # Injected client is NOT closed when owns_client defaults to False
    await cb_closed.aclose()
    assert failing.close_calls == 0

    # URL validation errors
    with pytest.raises(ValueError, match="CIRCUIT_BREAKER_BACKEND='redis'"):
        RedisCircuitBreaker("logs", redis_url=None)
    with pytest.raises(ValueError, match="redis:// or rediss://"):
        RedisCircuitBreaker("logs", redis_url="http://localhost:6379/0")

    # Factory + create_shared_redis_client ownership
    fake_owned = _FakeRedisHashClient()
    seen_urls: list[str] = []

    def _fake_from_url(url: str, **_kwargs: Any) -> _FakeRedisHashClient:
        seen_urls.append(url)
        return fake_owned

    monkeypatch.setattr("apps.gateway.circuit_breaker.aioredis.from_url", _fake_from_url)

    shared = create_shared_redis_client("rediss://redis.internal:6380/0")
    assert seen_urls == ["rediss://redis.internal:6380/0"]

    metrics = GatewayMetrics()
    manager = DownstreamClientManager(
        [
            DownstreamServerConfig(name="logs", url="http://logs/mcp", service_token="tok-1"),
            DownstreamServerConfig(name="github", url="http://gh/mcp", service_token="tok-2"),
        ],
        metrics=metrics,
        circuit_breaker_backend="redis",
        circuit_breaker_fail_closed=False,
        redis_client=shared,
        owns_redis_client=True,
    )
    assert await manager.ping_redis() is True
    await manager.aclose()
    assert fake_owned.close_calls == 1

    # build_circuit_breaker factory variants
    mem_cb = build_circuit_breaker("logs", backend="memory")
    assert isinstance(mem_cb, CircuitBreaker)
    redis_cb = build_circuit_breaker(
        "logs",
        backend="redis",
        redis_url="redis://localhost:6379/0",
    )
    assert isinstance(redis_cb, RedisCircuitBreaker)
    assert await redis_cb.call(_return_ok) == "ok"
    await redis_cb.aclose()
    assert fake_owned.close_calls == 2

    with pytest.raises(ValueError, match="CIRCUIT_BREAKER_BACKEND"):
        build_circuit_breaker("logs", backend="bogus")
