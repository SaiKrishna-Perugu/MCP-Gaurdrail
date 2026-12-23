"""Shared async integration and security test fixtures for mcp-guardrail."""

import asyncio
import sys
from collections.abc import AsyncIterator, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from apps.gateway.app import create_gateway_app
from apps.gateway.auth import JWTAuthenticator, create_access_token
from apps.gateway.downstream.registry import DownstreamServerConfig
from apps.gateway.policy import PolicyEngine
from apps.gateway.rate_limit import AsyncRateLimiter
from apps.mcp_servers.github_server import GitHubStore
from apps.mcp_servers.github_server import create_app as create_github_app
from apps.mcp_servers.logs_server import LogsStore
from apps.mcp_servers.logs_server import create_app as create_logs_app
from apps.mcp_servers.runbooks_server import create_app as create_runbooks_app
from apps.shared.config import GatewaySettings
from apps.shared.db.engine import (
    create_async_db_engine,
    create_session_factory,
    init_db_schema,
)

TEST_JWT_SECRET = "test-gateway-jwt-secret-key-at-least-32-bytes"
TEST_LOGS_TOKEN = "test-logs-service-token"
TEST_GITHUB_TOKEN = "test-github-service-token"
TEST_RUNBOOKS_TOKEN = "test-runbooks-service-token"


def pytest_configure(config: pytest.Config) -> None:
    """Use SelectorEventLoop on Windows so psycopg async connection pools operate cleanly."""
    if sys.platform == "win32":
        policy_cls: Any = getattr(asyncio, "WindowsSelectorEventLoopPolicy", None)
        if policy_cls is not None:
            asyncio.set_event_loop_policy(policy_cls())


class MutableClock:
    """Deterministic controllable UTC + monotonic clock for tests."""

    def __init__(self, start_utc: datetime | None = None, start_mono: float = 1000.0) -> None:
        self._utc = start_utc or datetime(2026, 12, 14, 18, 0, 0, tzinfo=UTC)
        self._mono = start_mono

    def utc_now(self) -> datetime:
        return self._utc

    def monotonic_now(self) -> float:
        return self._mono

    def advance(self, seconds: float) -> None:
        self._utc = self._utc + timedelta(seconds=seconds)
        self._mono += seconds


def make_asgi_client_factory(app: Any) -> Any:
    """Build an httpx_client_factory backed by httpx.ASGITransport for in-process MCP calls."""

    def _factory(
        headers: dict[str, str] | None = None,
        timeout: httpx.Timeout | None = None,
        auth: httpx.Auth | None = None,
    ) -> httpx.AsyncClient:
        kwargs: dict[str, Any] = {"transport": httpx.ASGITransport(app=app)}
        if headers is not None:
            kwargs["headers"] = headers
        if timeout is not None:
            kwargs["timeout"] = timeout
        if auth is not None:
            kwargs["auth"] = auth
        return httpx.AsyncClient(**kwargs)

    return _factory


def mint_jwt(
    *,
    role: str | list[str] = "viewer",
    sub: str = "user-1",
    tenant_id: str = "default",
    secret: str = TEST_JWT_SECRET,
    algorithm: str = "HS256",
    issuer: str = "mcp-guardrail",
    audience: str = "mcp-guardrail-gateway",
    expires_delta_seconds: int = 3600,
    jti: str | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """Mint a signed test JWT for gateway authentication."""
    roles = [role] if isinstance(role, str) else list(role)
    return create_access_token(
        sub=sub,
        tenant_id=tenant_id,
        roles=roles,
        secret=secret,
        algorithm=algorithm,
        issuer=issuer,
        audience=audience,
        expires_delta_seconds=expires_delta_seconds,
        jti=jti,
        extra_claims=extra_claims,
    )


@dataclass
class GatewayTestEnv:
    """In-process gateway + 3 FastMCP servers + SQLite DB test harness."""

    app: FastAPI
    logs_store: LogsStore
    github_store: GitHubStore
    engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]
    settings: GatewaySettings
    clock: MutableClock

    def mint_jwt(self, **kwargs: Any) -> str:
        return mint_jwt(**kwargs)

    @asynccontextmanager
    async def open_mcp(
        self,
        token: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> AsyncIterator[ClientSession]:
        req_headers = {"Authorization": f"Bearer {token}"}
        if headers:
            req_headers.update(headers)
        async with (
            streamablehttp_client(
                "http://testserver/mcp",
                headers=req_headers,
                httpx_client_factory=make_asgi_client_factory(self.app),
            ) as (read_stream, write_stream, _get_session_id),
            ClientSession(read_stream, write_stream) as session,
        ):
            await session.initialize()
            yield session

    @asynccontextmanager
    async def http_client(self) -> AsyncIterator[httpx.AsyncClient]:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app),
            base_url="http://testserver",
        ) as client:
            yield client


@asynccontextmanager
async def build_gateway_test_env(
    *,
    policy_engine: PolicyEngine | None = None,
    rate_limiter: AsyncRateLimiter | None = None,
    authenticator: JWTAuthenticator | None = None,
    settings_override: GatewaySettings | None = None,
    max_request_bytes: int = 262144,
    extra_downstream_configs: Callable[
        [LogsStore, GitHubStore, async_sessionmaker[AsyncSession]],
        list[DownstreamServerConfig],
    ]
    | None = None,
) -> AsyncIterator[GatewayTestEnv]:
    """Spin up in-memory SQLite, 3 FastMCP servers, and Gateway app with full lifespans."""
    clock = MutableClock()
    engine = create_async_db_engine("sqlite+aiosqlite:///:memory:")
    await init_db_schema(engine)
    session_factory = create_session_factory(engine)

    logs_store = LogsStore()
    github_store = GitHubStore()

    settings = (
        settings_override
        if settings_override is not None
        else GatewaySettings(
            ENVIRONMENT="test",
            JWT_SECRET=TEST_JWT_SECRET,
            MAX_REQUEST_BYTES=max_request_bytes,
            REAPER_ENABLED=False,
            DOWNSTREAM_REDISCOVERY_INTERVAL_SECONDS=0.0,
        )
    )

    async with AsyncExitStack() as stack:
        if extra_downstream_configs is not None:
            configs = extra_downstream_configs(logs_store, github_store, session_factory)
        else:
            logs_app = create_logs_app(store=logs_store, service_token=TEST_LOGS_TOKEN)
            github_app = create_github_app(store=github_store, service_token=TEST_GITHUB_TOKEN)
            runbooks_app = create_runbooks_app(
                session_factory=session_factory,
                service_token=TEST_RUNBOOKS_TOKEN,
                auto_seed=True,
            )
            await stack.enter_async_context(logs_app.router.lifespan_context(logs_app))
            await stack.enter_async_context(github_app.router.lifespan_context(github_app))
            await stack.enter_async_context(runbooks_app.router.lifespan_context(runbooks_app))
            configs = [
                DownstreamServerConfig(
                    name="logs",
                    url="http://testserver/mcp",
                    service_token=TEST_LOGS_TOKEN,
                    asgi_app=logs_app,
                ),
                DownstreamServerConfig(
                    name="github",
                    url="http://testserver/mcp",
                    service_token=TEST_GITHUB_TOKEN,
                    asgi_app=github_app,
                ),
                DownstreamServerConfig(
                    name="runbooks",
                    url="http://testserver/mcp",
                    service_token=TEST_RUNBOOKS_TOKEN,
                    asgi_app=runbooks_app,
                ),
            ]

        gateway_app = create_gateway_app(
            settings=settings,
            session_factory=session_factory,
            downstream_configs=configs,
            policy=policy_engine,
            rate_limiter=rate_limiter,
            authenticator=authenticator,
            utc_clock=clock.utc_now,
            monotonic_clock=clock.monotonic_now,
        )
        await stack.enter_async_context(gateway_app.router.lifespan_context(gateway_app))

        try:
            yield GatewayTestEnv(
                app=gateway_app,
                logs_store=logs_store,
                github_store=github_store,
                engine=engine,
                session_factory=session_factory,
                settings=settings,
                clock=clock,
            )
        finally:
            await engine.dispose()


@pytest.fixture
async def gateway_env() -> AsyncIterator[GatewayTestEnv]:
    """Reusable full-stack in-process Gateway + 3 FastMCP servers fixture."""
    loop = asyncio.get_running_loop()
    ready: asyncio.Future[GatewayTestEnv] = loop.create_future()
    stop_event = asyncio.Event()

    async def _env_runner() -> None:
        try:
            async with build_gateway_test_env() as env:
                ready.set_result(env)
                await stop_event.wait()
        except BaseException as exc:
            if not ready.done():
                ready.set_exception(exc)

    task = asyncio.create_task(_env_runner())
    env = await ready
    try:
        yield env
    finally:
        stop_event.set()
        await task
