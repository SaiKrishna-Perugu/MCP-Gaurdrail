"""Read-only FastMCP server exposing incident observability logs."""

import os
from typing import Any

import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.applications import Starlette

from apps.mcp_servers.auth_middleware import (
    build_tool_server_app,
    default_transport_security_settings,
    resolve_service_token,
)
from apps.mcp_servers.logs_server.backends import (
    LogsBackend,
    LogsStore,
    MockLogsBackend,
    build_logs_backend,
)
from apps.shared.config import get_settings


def create_app(
    store: LogsStore | None = None,
    service_token: str | None = None,
    *,
    backend: LogsBackend | None = None,
) -> Starlette:
    """Create the authenticated Starlette + FastMCP logs server application."""
    if store is not None and backend is not None:
        raise ValueError("Pass either 'store' or 'backend', not both")

    settings = get_settings()
    owns_backend = backend is None and store is None
    if backend is not None:
        active_backend: LogsBackend = backend
    elif store is not None:
        active_backend = MockLogsBackend(store=store)
    else:
        active_backend = build_logs_backend(settings)

    resolved_token = resolve_service_token(
        explicit_token=service_token,
        env_var="MCP_LOGS_SERVICE_TOKEN",
        settings_token=settings.MCP_LOGS_SERVICE_TOKEN,
        environment=settings.ENVIRONMENT,
    )

    mcp = FastMCP(
        name="logs-server",
        instructions="Read-only observability logs and distributed trace lookup server.",
        stateless_http=True,
        json_response=True,
        streamable_http_path="/",
        transport_security=default_transport_security_settings(),
    )

    @mcp.tool()
    async def query_logs(
        service: str,
        level: str | None = None,
        query: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Query incident logs for a target service with optional level and text filters."""
        entries = await active_backend.query_logs(
            service=service,
            level=level,
            query=query,
            limit=limit,
        )
        return {
            "service": service,
            "count": len(entries),
            "entries": entries,
        }

    @mcp.tool()
    async def get_trace(trace_id: str) -> dict[str, Any]:
        """Retrieve all log spans associated with a distributed trace ID."""
        entries = await active_backend.get_trace(trace_id)
        return {
            "trace_id": trace_id,
            "found": len(entries) > 0,
            "span_count": len(entries),
            "entries": entries,
        }

    @mcp.tool()
    async def list_services() -> dict[str, Any]:
        """List all monitored services and their current log/error counts."""
        details = await active_backend.list_services()
        return {
            "services": [item["service"] for item in details],
            "details": details,
        }

    async def _shutdown_backend() -> None:
        if owns_backend:
            await active_backend.aclose()

    app = build_tool_server_app(
        mcp=mcp,
        service_token=resolved_token,
        service_name="logs-server",
        shutdown_hook=_shutdown_backend,
    )
    app.state.backend = active_backend
    app.state.store = active_backend.store if isinstance(active_backend, MockLogsBackend) else None
    return app


__all__ = ["LogsStore", "create_app"]


if __name__ == "__main__":
    host = os.getenv("MCP_SERVER_HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8001"))
    uvicorn.run(create_app(), host=host, port=port)
