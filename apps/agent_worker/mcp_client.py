"""North-side MCP Streamable HTTP client connecting exclusively to the Gateway /mcp endpoint."""

import asyncio
import json
from typing import Any, Protocol, runtime_checkable

import httpx
from mcp import ClientSession, types
from mcp.client.streamable_http import streamablehttp_client
from pydantic import BaseModel, Field

from apps.shared.telemetry import inject_trace_headers


class ToolCallResponse(BaseModel):
    """Normalized response parsed from an MCP CallToolResult."""

    tool_name: str
    is_error: bool = False
    error_code: str | None = None
    error_message: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    details: dict[str, Any] = Field(default_factory=dict)
    raw_text: str | None = None


@runtime_checkable
class McpToolClient(Protocol):
    """Protocol implemented by north-side MCP clients (Gateway or direct baseline)."""

    async def list_tools(self) -> list[dict[str, Any]]:
        """Discover visible MCP tools and JSON schemas."""
        ...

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
        """Invoke an MCP tool by qualified name."""
        ...

    async def report_llm_usage(
        self,
        incident_id: str,
        *,
        prompt_tokens: int,
        completion_tokens: int,
        cost_microusd: int,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Report LLM token and cost usage for an incident."""
        ...


def _normalize_base_url(gateway_url: str) -> str:
    stripped = gateway_url.rstrip("/")
    if stripped.endswith("/mcp"):
        return stripped[:-4]
    return stripped


def _normalize_mcp_url(gateway_url: str) -> str:
    stripped = gateway_url.rstrip("/")
    if stripped.endswith("/mcp"):
        return stripped
    return f"{stripped}/mcp"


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


def _extract_raw_text(result: types.CallToolResult) -> str | None:
    text_blocks = [block.text for block in result.content if isinstance(block, types.TextContent)]
    if not text_blocks:
        return None
    return "\n".join(text_blocks)


def _extract_payload(result: types.CallToolResult, raw_text: str | None) -> dict[str, Any]:
    if result.structuredContent is not None:
        return dict(result.structuredContent)
    if raw_text is not None:
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            return {"text": raw_text}
        if isinstance(parsed, dict):
            return parsed
        return {"result": parsed}
    return {}


class McpGatewayClient:
    """Async north-side MCP client communicating solely via Gateway /mcp with Bearer JWT."""

    def __init__(
        self,
        gateway_url: str,
        jwt_token: str,
        asgi_app: Any | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        self._base_url = _normalize_base_url(gateway_url)
        self._mcp_url = _normalize_mcp_url(gateway_url)
        self._jwt_token = jwt_token
        self._asgi_app = asgi_app
        self._timeout_seconds = timeout_seconds

    def _client_kwargs(self, extra_headers: dict[str, str] | None = None) -> dict[str, Any]:
        headers: dict[str, str] = {"Authorization": f"Bearer {self._jwt_token}"}
        if extra_headers:
            headers.update(extra_headers)
        inject_trace_headers(headers)
        kwargs: dict[str, Any] = {
            "url": self._mcp_url,
            "headers": headers,
            "timeout": self._timeout_seconds,
        }
        if self._asgi_app is not None:
            kwargs["httpx_client_factory"] = _make_asgi_client_factory(self._asgi_app)
        return kwargs

    async def list_tools(self) -> list[dict[str, Any]]:
        """Discover visible MCP tools and JSON schemas from the Gateway /mcp endpoint."""

        async def _list() -> list[dict[str, Any]]:
            async with (
                streamablehttp_client(**self._client_kwargs()) as (
                    read_stream,
                    write_stream,
                    _get_session_id,
                ),
                ClientSession(read_stream, write_stream) as session,
            ):
                await session.initialize()
                result = await session.list_tools()
                return [
                    {
                        "name": tool.name,
                        "description": tool.description or "",
                        "inputSchema": dict(tool.inputSchema or {"type": "object"}),
                    }
                    for tool in result.tools
                ]

        return await asyncio.wait_for(_list(), timeout=self._timeout_seconds)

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
        """Invoke a Gateway MCP tool with scoped Bearer JWT and guardrail headers."""
        extra_headers: dict[str, str] = {}
        if idempotency_key:
            extra_headers["Idempotency-Key"] = idempotency_key
        if approval_id:
            extra_headers["X-Approval-Id"] = approval_id
        if incident_id:
            extra_headers["X-Incident-Id"] = incident_id
        if correlation_id:
            extra_headers["X-Correlation-Id"] = correlation_id

        async def _invoke() -> types.CallToolResult:
            async with (
                streamablehttp_client(**self._client_kwargs(extra_headers)) as (
                    read_stream,
                    write_stream,
                    _get_session_id,
                ),
                ClientSession(read_stream, write_stream) as session,
            ):
                await session.initialize()
                return await session.call_tool(tool_name, arguments)

        result = await asyncio.wait_for(_invoke(), timeout=self._timeout_seconds)
        raw_text = _extract_raw_text(result)
        payload = _extract_payload(result, raw_text)

        if result.isError:
            raw_code = payload.get("code")
            error_code = str(raw_code) if raw_code is not None else "MCP_TOOL_ERROR"
            raw_msg = payload.get("message")
            error_message = str(raw_msg) if raw_msg is not None else (raw_text or "MCP tool error")
            raw_details = payload.get("details")
            details = dict(raw_details) if isinstance(raw_details, dict) else {}
            return ToolCallResponse(
                tool_name=tool_name,
                is_error=True,
                error_code=error_code,
                error_message=error_message,
                payload=payload,
                details=details,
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
        """Report LLM token and cost usage to the Gateway Control Plane."""
        headers: dict[str, str] = {"Authorization": f"Bearer {self._jwt_token}"}
        if correlation_id:
            headers["X-Correlation-Id"] = correlation_id
        inject_trace_headers(headers)
        client_kwargs: dict[str, Any] = {
            "base_url": self._base_url,
            "headers": headers,
            "timeout": self._timeout_seconds,
        }
        if self._asgi_app is not None:
            client_kwargs["transport"] = httpx.ASGITransport(app=self._asgi_app)
        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.post(
                f"/v1/incidents/{incident_id}/usage",
                json={
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "cost_microusd": cost_microusd,
                },
            )
            resp.raise_for_status()
            data: dict[str, Any] = resp.json()
            return data
