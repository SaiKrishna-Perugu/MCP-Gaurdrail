"""South-facing MCP client manager with tool discovery, namespacing, and circuit breakers."""

import asyncio
import json
import time
from collections.abc import Callable
from typing import Any

import httpx
from mcp import ClientSession, types
from mcp.client.streamable_http import streamablehttp_client

from apps.gateway.circuit_breaker import CircuitBreaker
from apps.gateway.downstream.registry import DownstreamServerConfig, DownstreamToolEntry
from apps.gateway.metrics import GatewayMetrics
from apps.mcp_servers.auth_middleware import SERVICE_TOKEN_HEADER
from apps.shared.canonical import compute_schema_hash
from apps.shared.contracts import ErrorCode, GuardrailError
from apps.shared.telemetry import inject_trace_headers


def _make_asgi_client_factory(asgi_app: Any) -> Any:
    def _factory(
        headers: dict[str, str] | None = None,
        timeout: httpx.Timeout | None = None,
        auth: httpx.Auth | None = None,
    ) -> httpx.AsyncClient:
        kwargs: dict[str, Any] = {"transport": httpx.ASGITransport(app=asgi_app)}
        if headers is not None:
            kwargs["headers"] = headers
        if timeout is not None:
            kwargs["timeout"] = timeout
        if auth is not None:
            kwargs["auth"] = auth
        return httpx.AsyncClient(**kwargs)

    return _factory


def _extract_call_tool_payload(result: types.CallToolResult) -> Any:
    if result.structuredContent is not None:
        return dict(result.structuredContent)

    text_blocks = [block.text for block in result.content if isinstance(block, types.TextContent)]
    if len(text_blocks) == 1:
        raw_text = text_blocks[0]
        try:
            return json.loads(raw_text)
        except json.JSONDecodeError:
            return {"text": raw_text}
    if text_blocks:
        return {"texts": text_blocks}
    return {}


def _extract_error_message(result: types.CallToolResult) -> str:
    parts = [block.text for block in result.content if isinstance(block, types.TextContent)]
    return "\n".join(parts) if parts else "Downstream MCP tool returned an error"


class DownstreamClientManager:
    """Manages connections, tool discovery, namespacing, and circuit breakers for MCP servers."""

    def __init__(
        self,
        configs: list[DownstreamServerConfig],
        *,
        metrics: GatewayMetrics | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._configs: dict[str, DownstreamServerConfig] = {}
        self._breakers: dict[str, CircuitBreaker] = {}
        self._tools: dict[str, DownstreamToolEntry] = {}
        self._metrics = metrics

        for cfg in configs:
            if "__" in cfg.name:
                raise ValueError(f"Server name {cfg.name!r} must not contain '__'")
            if cfg.name in self._configs:
                raise ValueError(f"Duplicate downstream server name: {cfg.name!r}")
            self._configs[cfg.name] = cfg
            breaker = CircuitBreaker(
                name=cfg.name,
                failure_threshold=cfg.failure_threshold,
                recovery_timeout_seconds=cfg.recovery_timeout_seconds,
                clock=clock,
            )
            self._breakers[cfg.name] = breaker
            self._sync_breaker_metric(cfg.name, breaker)

    def _sync_breaker_metric(self, server_name: str, breaker: CircuitBreaker) -> None:
        if self._metrics is not None:
            self._metrics.circuit_breaker_state.labels(server=server_name).set(int(breaker.state))

    def get_circuit_breaker(self, server_name: str) -> CircuitBreaker | None:
        """Return the CircuitBreaker for a configured downstream server."""
        return self._breakers.get(server_name)

    def _client_kwargs(self, cfg: DownstreamServerConfig) -> dict[str, Any]:
        headers: dict[str, str] = {SERVICE_TOKEN_HEADER: cfg.service_token}
        inject_trace_headers(headers)
        kwargs: dict[str, Any] = {
            "url": cfg.url,
            "headers": headers,
            "timeout": cfg.timeout_seconds,
        }
        if cfg.asgi_app is not None:
            kwargs["httpx_client_factory"] = _make_asgi_client_factory(cfg.asgi_app)
        return kwargs

    async def discover_tools(self) -> dict[str, DownstreamToolEntry]:
        """Connect to all configured servers, validate tool names, and cache schemas."""
        discovered: dict[str, DownstreamToolEntry] = {}

        for cfg in self._configs.values():

            async def _fetch(server_cfg: DownstreamServerConfig = cfg) -> list[types.Tool]:
                async with (
                    streamablehttp_client(**self._client_kwargs(server_cfg)) as (
                        read_stream,
                        write_stream,
                        _get_session_id,
                    ),
                    ClientSession(read_stream, write_stream) as session,
                ):
                    await session.initialize()
                    listed = await session.list_tools()
                    return list(listed.tools)

            tools = await asyncio.wait_for(_fetch(), timeout=cfg.timeout_seconds)
            for raw_tool in tools:
                if "__" in raw_tool.name:
                    raise ValueError(
                        f"Downstream tool {raw_tool.name!r} on server {cfg.name!r} "
                        "contains forbidden '__' delimiter"
                    )
                qualified_name = f"{cfg.name}__{raw_tool.name}"
                input_schema = dict(raw_tool.inputSchema or {"type": "object"})
                namespaced_tool = raw_tool.model_copy(update={"name": qualified_name})
                entry = DownstreamToolEntry(
                    qualified_name=qualified_name,
                    server_name=cfg.name,
                    raw_name=raw_tool.name,
                    tool=namespaced_tool,
                    input_schema=input_schema,
                    schema_hash=compute_schema_hash(input_schema),
                )
                discovered[qualified_name] = entry

        self._tools = discovered
        return dict(self._tools)

    def list_all_tools(self) -> list[types.Tool]:
        """Return all discovered namespaced MCP tools."""
        return [entry.tool for entry in self._tools.values()]

    def get_tool(self, qualified_name: str) -> DownstreamToolEntry | None:
        """Return a discovered tool entry by qualified <server>__<tool> name."""
        return self._tools.get(qualified_name)

    async def call_tool(self, qualified_name: str, arguments: dict[str, Any]) -> Any:
        """Execute a qualified downstream tool under circuit breaker and timeout protection."""
        entry = self._tools.get(qualified_name)
        if entry is None:
            raise GuardrailError(
                ErrorCode.NOT_FOUND,
                f"Unknown downstream tool '{qualified_name}'",
                status_code=404,
            )

        cfg = self._configs[entry.server_name]
        breaker = self._breakers[entry.server_name]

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
                return await session.call_tool(entry.raw_name, arguments)

        try:
            result = await breaker.call(
                lambda: asyncio.wait_for(_invoke(), timeout=cfg.timeout_seconds)
            )
        except GuardrailError:
            self._sync_breaker_metric(entry.server_name, breaker)
            raise
        except Exception as exc:
            self._sync_breaker_metric(entry.server_name, breaker)
            raise GuardrailError(
                ErrorCode.DOWNSTREAM_ERROR,
                f"Downstream call to '{qualified_name}' failed: {exc}",
                status_code=502,
                details={"server": entry.server_name, "tool_name": qualified_name},
            ) from exc

        self._sync_breaker_metric(entry.server_name, breaker)

        if result.isError:
            raise GuardrailError(
                ErrorCode.DOWNSTREAM_ERROR,
                _extract_error_message(result),
                status_code=502,
                details={"server": entry.server_name, "tool_name": qualified_name},
            )

        return _extract_call_tool_payload(result)
