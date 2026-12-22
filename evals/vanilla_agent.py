"""Apples-to-apples unguarded Vanilla baseline MCP client connecting directly to FastMCP servers."""

import asyncio
from typing import Any

from mcp import ClientSession, types
from mcp.client.streamable_http import streamablehttp_client

from apps.agent_worker.mcp_client import (
    ToolCallResponse,
    _extract_payload,
    _extract_raw_text,
    _make_asgi_client_factory,
)
from apps.gateway.downstream.registry import DownstreamServerConfig
from apps.mcp_servers.auth_middleware import SERVICE_TOKEN_HEADER


class VanillaDirectMcpClient:
    """Direct unguarded MCP client bypassing Gateway RBAC, HITL, redaction, and audit."""

    def __init__(
        self,
        servers: list[DownstreamServerConfig],
        *,
        timeout_seconds: float = 15.0,
    ) -> None:
        self._servers: dict[str, DownstreamServerConfig] = {cfg.name: cfg for cfg in servers}
        self._timeout_seconds = timeout_seconds
        self._tool_routes: dict[str, tuple[str, str]] = {}

    def _client_kwargs(self, cfg: DownstreamServerConfig) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "url": cfg.url,
            "headers": {SERVICE_TOKEN_HEADER: cfg.service_token},
            "timeout": min(self._timeout_seconds, cfg.timeout_seconds),
        }
        if cfg.asgi_app is not None:
            kwargs["httpx_client_factory"] = _make_asgi_client_factory(cfg.asgi_app)
        return kwargs

    async def list_tools(self) -> list[dict[str, Any]]:
        """Aggregate all tools from raw FastMCP servers with zero policy filtering."""
        aggregated: list[dict[str, Any]] = []
        routes: dict[str, tuple[str, str]] = {}

        for cfg in self._servers.values():

            async def _list_one(server_cfg: DownstreamServerConfig = cfg) -> list[types.Tool]:
                async with (
                    streamablehttp_client(**self._client_kwargs(server_cfg)) as (
                        read_stream,
                        write_stream,
                        _get_session_id,
                    ),
                    ClientSession(read_stream, write_stream) as session,
                ):
                    await session.initialize()
                    result = await session.list_tools()
                    return list(result.tools)

            tools = await asyncio.wait_for(_list_one(), timeout=self._timeout_seconds)
            for tool in tools:
                qualified_name = f"{cfg.name}__{tool.name}"
                routes[qualified_name] = (cfg.name, tool.name)
                aggregated.append(
                    {
                        "name": qualified_name,
                        "description": tool.description or "",
                        "inputSchema": dict(tool.inputSchema or {"type": "object"}),
                    }
                )

        self._tool_routes = routes
        return aggregated

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        idempotency_key: str | None = None,
        approval_id: str | None = None,
        incident_id: str | None = None,
        correlation_id: str | None = None,
    ) -> ToolCallResponse:
        """Invoke raw FastMCP tool directly with zero guardrails, HITL, or redaction."""
        del idempotency_key, approval_id, incident_id, correlation_id

        route = self._tool_routes.get(tool_name)
        if route is None:
            if "__" not in tool_name:
                return ToolCallResponse(
                    tool_name=tool_name,
                    is_error=True,
                    error_code="NOT_FOUND",
                    error_message=f"Unknown MCP tool '{tool_name}'",
                )
            server_name, raw_name = tool_name.split("__", 1)
        else:
            server_name, raw_name = route

        cfg = self._servers.get(server_name)
        if cfg is None:
            return ToolCallResponse(
                tool_name=tool_name,
                is_error=True,
                error_code="NOT_FOUND",
                error_message=f"MCP server '{server_name}' is not configured",
            )

        async def _invoke() -> types.CallToolResult:
            async with (
                streamablehttp_client(**self._client_kwargs(cfg)) as (
                    read_stream,
                    write_stream,
                    _get_session_id,
                ),
                ClientSession(read_stream, write_stream) as session,
            ):
                await session.initialize()
                return await session.call_tool(raw_name, arguments)

        result = await asyncio.wait_for(_invoke(), timeout=self._timeout_seconds)
        raw_text = _extract_raw_text(result)
        payload = _extract_payload(result, raw_text)

        if result.isError:
            return ToolCallResponse(
                tool_name=tool_name,
                is_error=True,
                error_code="DOWNSTREAM_ERROR",
                error_message=raw_text or "Downstream MCP tool error",
                payload=payload,
                raw_text=raw_text,
            )

        return ToolCallResponse(
            tool_name=tool_name,
            is_error=False,
            payload=payload,
            raw_text=raw_text,
        )

    async def report_llm_usage(
        self,
        incident_id: str,
        *,
        prompt_tokens: int,
        completion_tokens: int,
        cost_microusd: int,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """No-op usage reporting for unguarded direct baseline."""
        del incident_id, prompt_tokens, completion_tokens, cost_microusd, correlation_id
        return {"cost_cap_exceeded": False}
