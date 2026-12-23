"""Unit tests for in-memory and distributed Redis sliding-window rate limiters."""

import math
from typing import Any

import pytest
from redis.exceptions import RedisError

from apps.gateway.rate_limit import (
    AsyncRateLimiter,
    RateLimiter,
    RedisRateLimiter,
    build_rate_limiter,
    validate_redis_url,
)
from apps.shared.config import GatewaySettings
from apps.shared.contracts import ErrorCode, GuardrailError


class _FakeClock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _FakeRedisSortedSetClient:
    """In-memory sorted-set fake mirroring the RedisRateLimiter Lua script semantics."""

    def __init__(self, *, fail_with: BaseException | None = None) -> None:
        self.zsets: dict[str, dict[str, float]] = {}
        self.ttls_ms: dict[str, int] = {}
        self.fail_with = fail_with
        self.closed = False
        self.seen_keys: list[str] = []
        self.seen_members: list[str] = []

    async def eval(self, _script: str, numkeys: int, *keys_and_args: Any) -> list[int]:
        assert numkeys == 1
        if self.fail_with is not None:
            raise self.fail_with
        key = str(keys_and_args[0])
        now_ms = int(keys_and_args[1])
        window_ms = int(keys_and_args[2])
        limit = int(keys_and_args[3])
        member = str(keys_and_args[4])

        self.seen_keys.append(key)
        self.seen_members.append(member)

        cutoff = now_ms - window_ms
        bucket = self.zsets.setdefault(key, {})
        expired = [m for m, score in bucket.items() if score <= cutoff]
        for m in expired:
            del bucket[m]

        count = len(bucket)
        if count >= limit:
            oldest_score = min(bucket.values()) if bucket else float(now_ms)
            retry_ms = max(0, math.floor(oldest_score + window_ms - now_ms))
            return [0, count, retry_ms]

        bucket[member] = float(now_ms)
        self.ttls_ms[key] = window_ms
        return [1, limit - count - 1, 0]

    async def aclose(self) -> None:
        self.closed = True


def test_in_memory_rate_limiter_sync_check_and_window_expiry() -> None:
    clock = _FakeClock(100.0)
    limiter = RateLimiter(limit=2, window_seconds=10.0, clock=clock)
    assert isinstance(limiter, AsyncRateLimiter)

    assert limiter.check("t1", "alice") == 1
    assert limiter.check("t1", "alice") == 0
    with pytest.raises(GuardrailError) as exc:
        limiter.check("t1", "alice")
    assert exc.value.code == ErrorCode.RATE_LIMITED
    assert exc.value.status_code == 429

    # Different tenant or sub has independent quota
    assert limiter.check("t2", "alice") == 1

    clock.advance(10.1)
    assert limiter.check("t1", "alice") == 1


async def test_in_memory_rate_limiter_async_and_zero_limit() -> None:
    clock = _FakeClock(50.0)
    limiter = RateLimiter(limit=2, window_seconds=30.0, clock=clock)
    assert await limiter.remaining("t1", "bob") == 2
    assert await limiter.check_and_consume("t1", "bob") == 1
    await limiter.check_or_raise("t1", "bob")
    assert await limiter.remaining("t1", "bob") == 0
    with pytest.raises(GuardrailError) as exc:
        await limiter.check_or_raise("t1", "bob")
    assert exc.value.code == ErrorCode.RATE_LIMITED
    await limiter.aclose()

    zero_limiter = RateLimiter(limit=0, window_seconds=30.0, clock=clock)
    assert await zero_limiter.remaining("t1", "bob") == 0
    with pytest.raises(GuardrailError) as zero_exc:
        await zero_limiter.check_or_raise("t1", "bob")
    assert zero_exc.value.code == ErrorCode.RATE_LIMITED


async def test_redis_rate_limiter_shared_counter_same_ms_burst_and_key_escaping() -> None:
    clock = _FakeClock(1700000000.123)
    fake_redis = _FakeRedisSortedSetClient()

    gw1 = RedisRateLimiter(limit=3, window_seconds=60.0, client=fake_redis, wall_clock=clock)
    gw2 = RedisRateLimiter(limit=3, window_seconds=60.0, client=fake_redis, wall_clock=clock)
    assert isinstance(gw1, AsyncRateLimiter)

    # Burst at identical millisecond across two gateway instances shares the same counter
    assert await gw1.check_and_consume("tenant:a", "user:1") == 2
    assert await gw2.check_and_consume("tenant:a", "user:1") == 1
    assert await gw1.check_and_consume("tenant:a", "user:1") == 0

    with pytest.raises(GuardrailError) as exc:
        await gw2.check_or_raise("tenant:a", "user:1")
    assert exc.value.code == ErrorCode.RATE_LIMITED
    assert exc.value.status_code == 429

    # Same-ms members are unique and the rejected 4th call did not ZADD
    assert len(set(fake_redis.seen_members)) == 4
    assert len(fake_redis.zsets[fake_redis.seen_keys[0]]) == 3

    # Escaped keys prevent delimiter collision for tenant/sub containing ':'
    assert await gw1.check_and_consume("tenant", "a:user:1") == 2
    assert fake_redis.seen_keys[0] != fake_redis.seen_keys[-1]
    assert "%3A" in fake_redis.seen_keys[0]

    # Window slides forward and allows again
    clock.advance(61.0)
    assert await gw2.check_and_consume("tenant:a", "user:1") == 2

    # Injected client is NOT closed by aclose()
    await gw1.aclose()
    assert fake_redis.closed is False


@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: RedisError("connection refused"),
        lambda: OSError("socket reset"),
        lambda: TimeoutError("timed out"),
    ],
)
async def test_redis_rate_limiter_fail_closed_vs_fail_open(exc_factory: Any) -> None:
    failing = _FakeRedisSortedSetClient(fail_with=exc_factory())

    closed_limiter = RedisRateLimiter(limit=5, fail_closed=True, client=failing)
    with pytest.raises(GuardrailError) as exc:
        await closed_limiter.check_or_raise("t1", "u1")
    assert exc.value.code == ErrorCode.DOWNSTREAM_ERROR
    assert exc.value.status_code == 503

    open_limiter = RedisRateLimiter(limit=5, fail_closed=False, client=failing)
    remaining = await open_limiter.check_and_consume("t1", "u1")
    assert remaining == 5


async def test_redis_rate_limiter_zero_limit_url_validation_and_owned_aclose(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    zero = RedisRateLimiter(limit=0, client=_FakeRedisSortedSetClient())
    with pytest.raises(GuardrailError) as exc:
        await zero.check_or_raise("t1", "u1")
    assert exc.value.code == ErrorCode.RATE_LIMITED
    assert exc.value.status_code == 429

    with pytest.raises(ValueError, match="REDIS_URL"):
        RedisRateLimiter(redis_url=None)
    with pytest.raises(ValueError, match="redis://"):
        RedisRateLimiter(redis_url="http://redis:6379/0")

    fake_owned = _FakeRedisSortedSetClient()
    captured_urls: list[str] = []

    def _fake_from_url(url: str, **_kwargs: Any) -> _FakeRedisSortedSetClient:
        captured_urls.append(url)
        return fake_owned

    monkeypatch.setattr("apps.gateway.rate_limit.aioredis.from_url", _fake_from_url)

    owned_limiter = build_rate_limiter(
        GatewaySettings(
            RATE_LIMIT_BACKEND="redis",
            REDIS_URL="rediss://redis.internal:6380/0",
            RATE_LIMIT_FAIL_CLOSED=True,
        ),
        limit=10,
    )
    assert isinstance(owned_limiter, RedisRateLimiter)
    assert await owned_limiter.check_and_consume("t1", "u1") == 9
    assert captured_urls == ["rediss://redis.internal:6380/0"]

    await owned_limiter.aclose()
    assert fake_owned.closed is True

    mem_limiter = build_rate_limiter(GatewaySettings(RATE_LIMIT_BACKEND="memory"), limit=5)
    assert isinstance(mem_limiter, RateLimiter)

    with pytest.raises(ValueError, match="RATE_LIMIT_BACKEND"):
        build_rate_limiter(GatewaySettings(RATE_LIMIT_BACKEND="unknown"), limit=5)


async def test_redis_rate_limiter_ping_and_validate_redis_url() -> None:
    with pytest.raises(ValueError, match="CIRCUIT_BREAKER_BACKEND='redis'"):
        validate_redis_url("", backend_env_name="CIRCUIT_BREAKER_BACKEND")

    class _PingClient(_FakeRedisSortedSetClient):
        def __init__(self, *, ping_ok: bool = True, ping_err: BaseException | None = None) -> None:
            super().__init__()
            self._ping_ok = ping_ok
            self._ping_err = ping_err

        async def ping(self) -> bool:
            if self._ping_err is not None:
                raise self._ping_err
            return self._ping_ok

    ok_limiter = RedisRateLimiter(limit=5, client=_PingClient(ping_ok=True))
    assert await ok_limiter.ping() is True

    err_limiter = RedisRateLimiter(limit=5, client=_PingClient(ping_err=RedisError("down")))
    assert await err_limiter.ping() is False
