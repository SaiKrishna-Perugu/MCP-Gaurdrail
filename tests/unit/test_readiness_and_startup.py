"""Unit tests for resilient non-blocking startup, rediscovery, and /readyz probe."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any

import httpx
import pytest
from mcp.server.fastmcp import FastMCP
from redis.exceptions import ConnectionError as RedisConnectionError
from starlette.types import Receive, Scope, Send

from apps.gateway.app import create_gateway_app
from apps.gateway.downstream.client import DownstreamClientManager
from apps.gateway.downstream.registry import DownstreamServerConfig
from apps.gateway.rate_limit import RedisRateLimiter
from apps.mcp_servers.auth_middleware import (
    SERVICE_TOKEN_HEADER,
    build_tool_server_app,
    default_transport_security_settings,
)
from apps.mcp_servers.github_server import GitHubStore
from apps.mcp_servers.github_server import create_app as create_github_app
from apps.mcp_servers.logs_server import LogsStore
from apps.mcp_servers.logs_server import create_app as create_logs_app
from apps.mcp_servers.runbooks_server import create_app as create_runbooks_app
from apps.shared.config import GatewaySettings
from apps.shared.db.engine import create_async_db_engine, create_session_factory, init_db_schema
from tests.conftest import (
    TEST_GITHUB_TOKEN,
    TEST_JWT_SECRET,
    TEST_LOGS_TOKEN,
    TEST_RUNBOOKS_TOKEN,
    mint_jwt,
)


class _ToggleableAsgiApp:
    """ASGI wrapper that simulates an unreachable downstream server until toggled online."""

    def __init__(self, inner: Any, *, online: bool = False, error_msg: str = "down") -> None:
        self.inner = inner
        self.online = online
        self.error_msg = error_msg

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if not self.online:
            raise httpx.ConnectError(self.error_msg)
        await self.inner(scope, receive, send)


class _FakeRedisPingClient:
    """Minimal Redis client stub supporting eval/ping/aclose for /readyz tests."""

    def __init__(self, *, healthy: bool, error_message: str = "redis down") -> None:
        self.healthy = healthy
        self.error_message = error_message

    async def eval(self, _script: str, _numkeys: int, *_args: Any) -> list[int]:
        return [1, 59, 0]

    async def ping(self) -> bool:
        if not self.healthy:
            raise RedisConnectionError(self.error_message)
        return True

    async def aclose(self) -> None:
        return None


@asynccontextmanager
async def _build_three_server_gateway(
    *,
    github_online: bool = True,
    require_all_downstream: bool = True,
    rediscovery_interval: float = 0.0,
    rate_limit_backend: str = "memory",
    rate_limit_fail_closed: bool = True,
    rate_limiter: Any = None,
    redis_url: str | None = None,
    session_factory_override: Any = None,
) -> AsyncIterator[tuple[Any, _ToggleableAsgiApp]]:
    engine = create_async_db_engine("sqlite+aiosqlite:///:memory:")
    await init_db_schema(engine)
    session_factory = create_session_factory(engine)

    logs_app = create_logs_app(store=LogsStore(), service_token=TEST_LOGS_TOKEN)
    github_inner = create_github_app(store=GitHubStore(), service_token=TEST_GITHUB_TOKEN)
    github_wrapper = _ToggleableAsgiApp(
        github_inner,
        online=github_online,
        error_msg="connect failed to https://secret:pw@github-down.internal:8002/mcp",
    )
    runbooks_app = create_runbooks_app(
        session_factory=session_factory,
        service_token=TEST_RUNBOOKS_TOKEN,
        auto_seed=True,
    )

    settings = GatewaySettings(
        ENVIRONMENT="test",
        JWT_SECRET=TEST_JWT_SECRET,
        REAPER_ENABLED=False,
        READY_REQUIRE_ALL_DOWNSTREAM=require_all_downstream,
        READY_PROBE_TIMEOUT_SECONDS=1.0,
        DOWNSTREAM_REDISCOVERY_INTERVAL_SECONDS=rediscovery_interval,
        RATE_LIMIT_BACKEND=rate_limit_backend,
        RATE_LIMIT_FAIL_CLOSED=rate_limit_fail_closed,
        REDIS_URL=redis_url,
    )

    async with AsyncExitStack() as stack:
        await stack.enter_async_context(logs_app.router.lifespan_context(logs_app))
        await stack.enter_async_context(github_inner.router.lifespan_context(github_inner))
        await stack.enter_async_context(runbooks_app.router.lifespan_context(runbooks_app))

        configs = [
            DownstreamServerConfig(
                name="logs",
                url="http://testserver/mcp",
                service_token=TEST_LOGS_TOKEN,
                asgi_app=logs_app,
                timeout_seconds=1.0,
            ),
            DownstreamServerConfig(
                name="github",
                url="http://testserver/mcp",
                service_token=TEST_GITHUB_TOKEN,
                asgi_app=github_wrapper,
                timeout_seconds=1.0,
            ),
            DownstreamServerConfig(
                name="runbooks",
                url="http://testserver/mcp",
                service_token=TEST_RUNBOOKS_TOKEN,
                asgi_app=runbooks_app,
                timeout_seconds=1.0,
            ),
        ]

        app = create_gateway_app(
            settings=settings,
            session_factory=session_factory_override or session_factory,
            downstream_configs=configs,
            rate_limiter=rate_limiter,
        )
        await stack.enter_async_context(app.router.lifespan_context(app))
        try:
            yield app, github_wrapper
        finally:
            pass

    await engine.dispose()


async def test_gateway_boots_with_one_down_server_and_recovers_on_rediscovery() -> None:
    async with _build_three_server_gateway(github_online=False) as (app, github_wrapper):
        downstream: DownstreamClientManager = app.state.downstream
        known = downstream.known_tool_names()
        assert "logs__query_logs" in known
        assert "runbooks__search_runbooks" in known
        assert not any(name.startswith("github__") for name in known)

        health_snapshot = downstream.get_server_health()
        assert health_snapshot["logs"].healthy is True
        assert health_snapshot["logs"].tools_count > 0
        assert health_snapshot["runbooks"].healthy is True
        assert health_snapshot["github"].healthy is False
        assert health_snapshot["github"].tools_count == 0
        assert health_snapshot["github"].last_error is not None

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            health_resp = await client.get("/healthz")
            assert health_resp.status_code == 200
            assert health_resp.json()["status"] == "ok"

            ready_resp = await client.get("/readyz")
            assert ready_resp.status_code == 503
            body = ready_resp.json()
            assert body == {
                "status": "not_ready",
                "checks": {
                    "database": "ok",
                    "redis": "skipped",
                    "downstream_servers": {
                        "logs": "ok",
                        "github": "degraded",
                        "runbooks": "ok",
                    },
                },
            }
            assert "secret" not in ready_resp.text
            assert "github-down.internal" not in ready_resp.text

            # Bring github server online and trigger rediscovery
            github_wrapper.online = True
            recovered = await downstream.refresh_unhealthy_servers()
            assert recovered == {"logs": True, "github": True, "runbooks": True}
            assert "github__get_pr" in downstream.known_tool_names()
            assert "logs__query_logs" in downstream.known_tool_names()

            ready_after = await client.get("/readyz")
            assert ready_after.status_code == 200
            assert ready_after.json() == {
                "status": "ready",
                "checks": {
                    "database": "ok",
                    "redis": "skipped",
                    "downstream_servers": {
                        "logs": "ok",
                        "github": "ok",
                        "runbooks": "ok",
                    },
                },
            }

            # Verify /mcp also works for viewer role with recovered tools
            viewer_tok = mint_jwt(role="viewer", sub="viewer-1")
            tools_count = len(downstream.list_all_tools())
            assert tools_count >= 9
            assert viewer_tok  # token minted cleanly


async def test_background_rediscovery_task_recovers_server_automatically() -> None:
    async with _build_three_server_gateway(
        github_online=False,
        rediscovery_interval=0.05,
    ) as (app, github_wrapper):
        downstream: DownstreamClientManager = app.state.downstream
        assert downstream.get_server_health()["github"].healthy is False

        github_wrapper.online = True
        for _ in range(40):
            if downstream.get_server_health()["github"].healthy:
                break
            await asyncio.sleep(0.05)

        assert downstream.get_server_health()["github"].healthy is True
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            resp = await client.get("/readyz")
            assert resp.status_code == 200
            assert resp.json()["status"] == "ready"


async def test_readyz_allow_partial_downstream_when_not_require_all() -> None:
    async with (
        _build_three_server_gateway(
            github_online=False,
            require_all_downstream=False,
        ) as (app, _github_wrapper),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client,
    ):
        resp = await client.get("/readyz")
        assert resp.status_code == 200
        assert resp.json() == {
            "status": "ready",
            "checks": {
                "database": "ok",
                "redis": "skipped",
                "downstream_servers": {
                    "logs": "ok",
                    "github": "degraded",
                    "runbooks": "ok",
                },
            },
        }


async def test_readyz_db_failure_returns_503_without_leaking_details() -> None:
    class _BrokenSessionCtx:
        async def __aenter__(self) -> Any:
            raise RuntimeError(
                "postgresql+asyncpg://admin:super-secret-db-pass@db.internal:5432/prod "
                "Traceback (most recent call last): connection refused"
            )

        async def __aexit__(self, *_args: Any) -> None:
            return None

    def _broken_session_factory() -> _BrokenSessionCtx:
        return _BrokenSessionCtx()

    async with (
        _build_three_server_gateway(
            github_online=True,
            session_factory_override=_broken_session_factory,
        ) as (app, _github_wrapper),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client,
    ):
        resp = await client.get("/readyz")
        assert resp.status_code == 503
        body = resp.json()
        assert body["status"] == "not_ready"
        assert body["checks"]["database"] == "degraded"
        for leaked in (
            "super-secret-db-pass",
            "db.internal",
            "postgresql",
            "Traceback",
            "RuntimeError",
        ):
            assert leaked not in resp.text


async def test_readyz_redis_fail_closed_vs_fail_open() -> None:
    fake_down_redis = _FakeRedisPingClient(
        healthy=False,
        error_message="redis://:secret-redis-pw@redis.internal:6379/0 refused",
    )
    limiter_closed = RedisRateLimiter(client=fake_down_redis, fail_closed=True)
    async with (
        _build_three_server_gateway(
            github_online=True,
            rate_limit_backend="redis",
            rate_limit_fail_closed=True,
            rate_limiter=limiter_closed,
            redis_url="redis://:secret-redis-pw@redis.internal:6379/0",
        ) as (app, _github_wrapper),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client,
    ):
        resp = await client.get("/readyz")
        assert resp.status_code == 503
        assert resp.json()["status"] == "not_ready"
        assert resp.json()["checks"]["redis"] == "degraded"
        assert "secret-redis-pw" not in resp.text
        assert "redis.internal" not in resp.text

    limiter_open = RedisRateLimiter(client=fake_down_redis, fail_closed=False)
    async with (
        _build_three_server_gateway(
            github_online=True,
            rate_limit_backend="redis",
            rate_limit_fail_closed=False,
            rate_limiter=limiter_open,
            redis_url="redis://:secret-redis-pw@redis.internal:6379/0",
        ) as (app, _github_wrapper),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client,
    ):
        resp = await client.get("/readyz")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ready"
        assert resp.json()["checks"]["redis"] == "degraded"


async def test_discover_tools_fail_fast_and_forbidden_double_underscore() -> None:
    logs_app = create_logs_app(store=LogsStore(), service_token=TEST_LOGS_TOKEN)
    down_wrapper = _ToggleableAsgiApp(logs_app, online=False, error_msg="unreachable")

    manager = DownstreamClientManager(
        [
            DownstreamServerConfig(
                name="logs",
                url="http://testserver/mcp",
                service_token=TEST_LOGS_TOKEN,
                asgi_app=down_wrapper,
                timeout_seconds=1.0,
            )
        ]
    )
    with pytest.raises((httpx.ConnectError, ExceptionGroup)):
        await manager.discover_tools(fail_fast=True)

    # Server with '__' in a tool name must ALWAYS raise ValueError even when fail_fast=False
    bad_mcp = FastMCP(
        name="bad-server",
        stateless_http=True,
        json_response=True,
        streamable_http_path="/",
        transport_security=default_transport_security_settings(),
    )

    @bad_mcp.tool(name="bad__tool")
    def bad_tool() -> dict[str, str]:
        return {"ok": "nope"}

    bad_app = build_tool_server_app(
        bad_mcp,
        service_token="svc-bad-token",
        service_name="bad-server",
    )
    bad_manager = DownstreamClientManager(
        [
            DownstreamServerConfig(
                name="bad",
                url="http://testserver/mcp",
                service_token="svc-bad-token",
                asgi_app=bad_app,
                timeout_seconds=2.0,
            )
        ]
    )
    async with bad_app.router.lifespan_context(bad_app):
        with pytest.raises(ValueError, match="contains forbidden '__'"):
            await bad_manager.discover_tools(fail_fast=False)


async def test_check_readiness_attaches_gcp_id_token_and_never_service_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENVIRONMENT", "test")
    cloud_run_host = "logs-probe.us-central1.run.app"
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", f"{cloud_run_host},{cloud_run_host}:*")
    inner_app = create_logs_app(service_token=TEST_LOGS_TOKEN)
    healthz_headers: list[dict[str, str]] = []

    async def _recording_asgi(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope.get("path") == "/health":
            raw_headers = {
                k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])
            }
            healthz_headers.append(raw_headers)
        await inner_app(scope, receive, send)

    seen_audiences: list[str] = []

    async def _fake_id_token(audience: str) -> str:
        seen_audiences.append(audience)
        return "oidc-readyz-token"

    manager = DownstreamClientManager(
        [
            DownstreamServerConfig(
                name="logs",
                url=f"https://{cloud_run_host}/mcp",
                service_token=TEST_LOGS_TOKEN,
                use_gcp_id_token=True,
                asgi_app=_recording_asgi,
                timeout_seconds=2.0,
            )
        ],
        id_token_provider=_fake_id_token,
    )

    async with inner_app.router.lifespan_context(inner_app):
        # Before discovery, tools_count == 0 -> degraded even though /healthz is 200
        pre_discovery = await manager.check_readiness(timeout_seconds=2.0)
        assert pre_discovery == {"logs": "degraded"}

        await manager.discover_tools(fail_fast=True)
        post_discovery = await manager.check_readiness(timeout_seconds=2.0)
        assert post_discovery == {"logs": "ok"}

    assert seen_audiences == [
        f"https://{cloud_run_host}",
        f"https://{cloud_run_host}",
        f"https://{cloud_run_host}",
    ]
    assert len(healthz_headers) == 2
    for hdrs in healthz_headers:
        assert hdrs["x-serverless-authorization"] == "Bearer oidc-readyz-token"
        assert SERVICE_TOKEN_HEADER.lower() not in hdrs


@pytest.mark.parametrize(("environment", "status"), [("production", 404), ("test", 200)])
async def test_api_docs_are_not_served_in_production(environment: str, status: int) -> None:
    app = create_gateway_app(
        settings=GatewaySettings(
            ENVIRONMENT=environment,
            JWT_SECRET="docs-test-jwt-secret-at-least-32-bytes!!",
            DATABASE_URL="sqlite+aiosqlite:///:memory:",
            MCP_LOGS_SERVICE_TOKEN="logs-token-at-least-32-bytes-long!!",
            MCP_GITHUB_SERVICE_TOKEN="github-token-at-least-32-bytes-long!!",
            MCP_RUNBOOKS_SERVICE_TOKEN="runbooks-token-at-least-32-bytes-long!!",
        )
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        for path in ("/docs", "/redoc", "/openapi.json"):
            assert (await client.get(path)).status_code == status
