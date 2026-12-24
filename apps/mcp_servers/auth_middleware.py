"""Service-token ASGI authentication middleware and Starlette builder for MCP tool servers."""

import hmac
import os
import secrets
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from opentelemetry import context as otel_context
from starlette.applications import Starlette
from starlette.datastructures import Headers
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.types import ASGIApp, Receive, Scope, Send

from apps.shared.telemetry import extract_trace_context, get_logger

logger = get_logger(__name__)

SERVICE_TOKEN_HEADER = "X-Gateway-Service-Token"  # noqa: S105

DEFAULT_ALLOWED_HOSTS: list[str] = [
    "localhost:*",
    "localhost",
    "127.0.0.1:*",
    "127.0.0.1",
    "testserver:*",
    "testserver",
    "logs-server:*",
    "logs-server",
    "github-server:*",
    "github-server",
    "runbooks-server:*",
    "runbooks-server",
]


def _parse_extra_allowed_hosts(raw: str | None) -> tuple[str, ...]:
    """Parse comma-separated host patterns from MCP_ALLOWED_HOSTS, trimmed and deduplicated."""
    if not raw:
        return ()
    seen: set[str] = set()
    hosts: list[str] = []
    for item in raw.split(","):
        host = item.strip()
        if host and host not in seen:
            seen.add(host)
            hosts.append(host)
    return tuple(hosts)


def default_transport_security_settings() -> TransportSecuritySettings:
    """Return DNS-rebinding TransportSecuritySettings shared by all south-facing MCP servers."""
    allowed = list(DEFAULT_ALLOWED_HOSTS)
    existing = set(allowed)
    for host in _parse_extra_allowed_hosts(os.getenv("MCP_ALLOWED_HOSTS")):
        if host not in existing:
            existing.add(host)
            allowed.append(host)
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed,
    )


def resolve_service_token(
    explicit_token: str | None,
    env_var: str,
    settings_token: str | None,
    environment: str = "production",
) -> str:
    """Resolve a non-empty service token from explicit arg, env var, settings, or dev ephemeral."""
    if explicit_token is not None:
        if not explicit_token:
            raise ValueError("service_token must not be empty")
        return explicit_token

    token = os.getenv(env_var) or settings_token
    if token:
        return token

    if environment.lower() == "production":
        raise ValueError(f"{env_var} must be configured in production")

    logger.warning("ephemeral_service_token_generated", env_var=env_var)
    return secrets.token_urlsafe(32)


def _is_protected_path(path: str) -> bool:
    return (
        path == "/mcp"
        or path.startswith("/mcp/")
        or path == "/internal"
        or path.startswith("/internal/")
    )


class ServiceTokenAuthMiddleware:
    """ASGI middleware requiring X-Gateway-Service-Token on /mcp/* and /internal/* paths."""

    def __init__(self, app: ASGIApp, service_token: str) -> None:
        if not service_token:
            raise ValueError("service_token must not be empty")
        self.app = app
        self._service_token = service_token

    def _is_authorized(self, scope: Scope) -> bool:
        headers = Headers(scope=scope)
        provided_token = headers.get(SERVICE_TOKEN_HEADER.lower())
        if not provided_token:
            return False
        return hmac.compare_digest(provided_token, self._service_token)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        scope_type = scope["type"]
        if scope_type not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        if not _is_protected_path(path):
            await self.app(scope, receive, send)
            return

        if not self._is_authorized(scope):
            if scope_type == "websocket":
                await send({"type": "websocket.close", "code": 4401})
                return
            response = JSONResponse(
                {"error": "unauthorized", "detail": "Invalid or missing service token"},
                status_code=401,
            )
            await response(scope, receive, send)
            return

        headers = Headers(scope=scope)
        otel_ctx = extract_trace_context({k.lower(): v for k, v in headers.items()})
        otel_token = otel_context.attach(otel_ctx)
        try:
            # Normalize exact /mcp to /mcp/ so Starlette Mount dispatches without a 307 redirect.
            if path == "/mcp":
                forwarded_scope: Scope = {
                    **scope,
                    "path": "/mcp/",
                    "raw_path": b"/mcp/",
                }
                await self.app(forwarded_scope, receive, send)
                return

            await self.app(scope, receive, send)
        finally:
            otel_context.detach(otel_token)


def build_tool_server_app(
    mcp: FastMCP,
    service_token: str,
    service_name: str,
    startup_hook: Callable[[], Awaitable[None]] | None = None,
    shutdown_hook: Callable[[], Awaitable[None]] | None = None,
    extra_routes: list[Route] | None = None,
) -> Starlette:
    """Wrap a FastMCP server in a Starlette app with /healthz and /mcp service-token auth."""
    if not service_token:
        raise ValueError("service_token must not be empty")

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": service_name}, status_code=200)

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with mcp.session_manager.run():
            if startup_hook is not None:
                await startup_hook()
            try:
                yield
            finally:
                if shutdown_hook is not None:
                    await shutdown_hook()

    mcp_asgi_app = mcp.streamable_http_app()
    routes = [
        # Cloud Run reserves some paths ending in "z", so remote callers use /health.
        Route("/health", endpoint=healthz, methods=["GET"]),
        Route("/healthz", endpoint=healthz, methods=["GET"]),
        *(extra_routes or []),
        Mount("/mcp", app=mcp_asgi_app),
    ]
    return Starlette(
        routes=routes,
        middleware=[
            Middleware(ServiceTokenAuthMiddleware, service_token=service_token),
        ],
        lifespan=lifespan,
    )
