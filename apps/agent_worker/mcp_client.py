"""North-side MCP Streamable HTTP client connecting exclusively to the Gateway /mcp endpoint."""

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

import httpx
from mcp import ClientSession, types
from mcp.client.streamable_http import streamablehttp_client
from pydantic import BaseModel, Field

from apps.shared.contracts import AgentJobDTO, NotificationDTO
from apps.shared.telemetry import inject_trace_headers

if TYPE_CHECKING:
    from apps.agent_worker.auth import AgentTokenProvider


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
        jwt_token: str | None = None,
        asgi_app: Any | None = None,
        timeout_seconds: float = 15.0,
        *,
        token_provider: "Callable[[], Awaitable[str]] | AgentTokenProvider | None" = None,
    ) -> None:
        if (jwt_token is None or not jwt_token.strip()) and token_provider is None:
            raise ValueError("Either jwt_token or token_provider must be provided")
        self._base_url = _normalize_base_url(gateway_url)
        self._mcp_url = _normalize_mcp_url(gateway_url)
        self._jwt_token = jwt_token
        self._token_provider = token_provider
        self._asgi_app = asgi_app
        self._timeout_seconds = timeout_seconds

    def _supports_refresh(self) -> bool:
        return bool(
            self._token_provider is not None
            and not callable(self._token_provider)
            and getattr(self._token_provider, "supports_refresh", False)
        )

    async def _get_token(self) -> str:
        if self._token_provider is not None:
            if callable(self._token_provider):
                return await self._token_provider()
            return await self._token_provider.get_token()
        if self._jwt_token is not None:
            return self._jwt_token
        raise ValueError("No authentication token configured")

    async def _force_refresh_token(self) -> str | None:
        if (
            self._supports_refresh()
            and self._token_provider is not None
            and not callable(self._token_provider)
        ):
            return await self._token_provider.force_refresh()
        return None

    def _client_kwargs(
        self,
        token: str,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        headers: dict[str, str] = {"Authorization": f"Bearer {token}"}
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

    async def _send_control_request(
        self,
        method: str,
        path: str,
        *,
        token: str,
        json_body: dict[str, Any] | None = None,
        correlation_id: str | None = None,
    ) -> httpx.Response:
        headers: dict[str, str] = {"Authorization": f"Bearer {token}"}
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
            return await client.request(method, path, json=json_body)

    async def _control_request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        correlation_id: str | None = None,
    ) -> httpx.Response:
        token = await self._get_token()
        resp = await self._send_control_request(
            method,
            path,
            token=token,
            json_body=json_body,
            correlation_id=correlation_id,
        )
        if resp.status_code == 401 and self._supports_refresh():
            refreshed = await self._force_refresh_token()
            if refreshed:
                resp = await self._send_control_request(
                    method,
                    path,
                    token=refreshed,
                    json_body=json_body,
                    correlation_id=correlation_id,
                )
        return resp

    async def list_tools(self) -> list[dict[str, Any]]:
        """Discover visible MCP tools and JSON schemas from the Gateway /mcp endpoint."""
        token = await self._get_token()

        async def _list() -> list[dict[str, Any]]:
            async with (
                streamablehttp_client(**self._client_kwargs(token)) as (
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
        token = await self._get_token()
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
                streamablehttp_client(**self._client_kwargs(token, extra_headers)) as (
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
        resp = await self._control_request(
            "POST",
            f"/v1/incidents/{incident_id}/usage",
            json_body={
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "cost_microusd": cost_microusd,
            },
            correlation_id=correlation_id,
        )
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
        return data

    async def create_servicenow_alert(self, alert: dict[str, Any]) -> bool:
        """Create an incident from ServiceNow. Return False when the gateway already has it."""
        resp = await self._control_request("POST", "/v1/alerts/servicenow", json_body=alert)
        resp.raise_for_status()
        return resp.status_code == 201

    async def claim_notifications(self, *, worker_id: str) -> list[NotificationDTO]:
        """Reserve messages that are ready to send."""
        resp = await self._control_request(
            "POST", "/v1/notifications/claim", json_body={"worker_id": worker_id}
        )
        resp.raise_for_status()
        return [NotificationDTO.model_validate(item) for item in resp.json()]

    async def finish_notification(
        self, notification_id: str, *, worker_id: str, error: str | None
    ) -> None:
        """Report that a message was sent, or why it was not."""
        resp = await self._control_request(
            "POST",
            f"/v1/notifications/{notification_id}/result",
            json_body={"worker_id": worker_id, "error": error},
        )
        resp.raise_for_status()

    async def claim_job(
        self,
        *,
        worker_id: str,
        lease_seconds: int | None = None,
        correlation_id: str | None = None,
    ) -> AgentJobDTO | None:
        """Claim the next eligible job from the Gateway Control Plane queue."""
        body: dict[str, Any] = {"worker_id": worker_id}
        if lease_seconds is not None:
            body["lease_seconds"] = lease_seconds
        resp = await self._control_request(
            "POST",
            "/v1/jobs/claim",
            json_body=body,
            correlation_id=correlation_id,
        )
        if resp.status_code == 204:
            return None
        resp.raise_for_status()
        return AgentJobDTO.model_validate(resp.json())

    async def heartbeat_job(
        self,
        job_id: str,
        *,
        worker_id: str,
        lease_seconds: int | None = None,
        correlation_id: str | None = None,
    ) -> AgentJobDTO:
        """Renew the active lease for a running job."""
        body: dict[str, Any] = {"worker_id": worker_id}
        if lease_seconds is not None:
            body["lease_seconds"] = lease_seconds
        resp = await self._control_request(
            "POST",
            f"/v1/jobs/{job_id}/heartbeat",
            json_body=body,
            correlation_id=correlation_id,
        )
        resp.raise_for_status()
        return AgentJobDTO.model_validate(resp.json())

    async def complete_job(
        self,
        job_id: str,
        *,
        worker_id: str,
        outcome: str,
        thread_id: str,
        pending_approval_id: str | None = None,
        result_json: dict[str, Any] | None = None,
        correlation_id: str | None = None,
    ) -> AgentJobDTO:
        """Report completion or awaiting_approval state for a claimed job."""
        body: dict[str, Any] = {
            "worker_id": worker_id,
            "outcome": outcome,
            "thread_id": thread_id,
        }
        if pending_approval_id is not None:
            body["pending_approval_id"] = pending_approval_id
        if result_json is not None:
            body["result_json"] = result_json
        resp = await self._control_request(
            "POST",
            f"/v1/jobs/{job_id}/complete",
            json_body=body,
            correlation_id=correlation_id,
        )
        resp.raise_for_status()
        return AgentJobDTO.model_validate(resp.json())

    async def fail_job(
        self,
        job_id: str,
        *,
        worker_id: str,
        error_message: str,
        correlation_id: str | None = None,
    ) -> AgentJobDTO:
        """Report an execution failure for a claimed job."""
        resp = await self._control_request(
            "POST",
            f"/v1/jobs/{job_id}/fail",
            json_body={"worker_id": worker_id, "error_message": error_message},
            correlation_id=correlation_id,
        )
        resp.raise_for_status()
        return AgentJobDTO.model_validate(resp.json())
