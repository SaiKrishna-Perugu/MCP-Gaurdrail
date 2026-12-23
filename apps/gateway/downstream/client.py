"""South-facing MCP client manager with tool discovery, namespacing, and circuit breakers."""

import asyncio
import base64
import json
import time
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlsplit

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

_GCP_METADATA_IDENTITY_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"
)
_GCP_TOKEN_REFRESH_SKEW_SECONDS = 60.0
_GCP_TOKEN_FALLBACK_TTL_SECONDS = 50.0 * 60.0


def _extract_jwt_expiry(token: str, *, fallback_expiry: float) -> float:
    """Decode unverified JWT payload 'exp' claim (base64url) or return fallback_expiry."""
    parts = token.split(".")
    if len(parts) != 3 or not parts[1]:
        return fallback_expiry
    payload_b64 = parts[1]
    padded = payload_b64 + "=" * (-len(payload_b64) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        claims = json.loads(raw.decode("utf-8"))
    except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError):
        return fallback_expiry
    if isinstance(claims, dict):
        exp = claims.get("exp")
        if isinstance(exp, int | float) and not isinstance(exp, bool):
            return float(exp)
    return fallback_expiry


class GcpIdTokenCache:
    """Per-audience cached fetcher for GCP Compute/Cloud Run OIDC ID tokens."""

    def __init__(
        self,
        *,
        metadata_url: str = _GCP_METADATA_IDENTITY_URL,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] = time.time,
        refresh_skew_seconds: float = _GCP_TOKEN_REFRESH_SKEW_SECONDS,
        fallback_ttl_seconds: float = _GCP_TOKEN_FALLBACK_TTL_SECONDS,
    ) -> None:
        self._metadata_url = metadata_url
        self._transport = transport
        self._clock = clock
        self._refresh_skew_seconds = refresh_skew_seconds
        self._fallback_ttl_seconds = fallback_ttl_seconds
        self._cache: dict[str, tuple[str, float]] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    async def get_token(self, audience: str) -> str:
        """Return a cached or freshly fetched GCP OIDC ID token for the target audience."""
        now = self._clock()
        cached = self._cache.get(audience)
        if cached is not None:
            token, expires_at = cached
            if now < expires_at - self._refresh_skew_seconds:
                return token

        lock = self._locks.setdefault(audience, asyncio.Lock())
        async with lock:
            now = self._clock()
            cached = self._cache.get(audience)
            if cached is not None:
                token, expires_at = cached
                if now < expires_at - self._refresh_skew_seconds:
                    return token

            client_kwargs: dict[str, Any] = {
                "timeout": 5.0,
                "follow_redirects": False,
            }
            if self._transport is not None:
                client_kwargs["transport"] = self._transport

            async with httpx.AsyncClient(**client_kwargs) as client:
                response = await client.get(
                    self._metadata_url,
                    headers={"Metadata-Flavor": "Google"},
                    params={"audience": audience, "format": "full"},
                )
                response.raise_for_status()
                token = response.text.strip()

            if not token:
                raise RuntimeError(
                    f"Empty GCP metadata identity token returned for audience {audience!r}"
                )

            expires_at = _extract_jwt_expiry(
                token,
                fallback_expiry=self._clock() + self._fallback_ttl_seconds,
            )
            self._cache[audience] = (token, expires_at)
            return token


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
        id_token_provider: Callable[[str], Awaitable[str]] | None = None,
    ) -> None:
        self._configs: dict[str, DownstreamServerConfig] = {}
        self._breakers: dict[str, CircuitBreaker] = {}
        self._tools: dict[str, DownstreamToolEntry] = {}
        self._metrics = metrics
        self._id_token_cache = GcpIdTokenCache()
        self._id_token_provider = id_token_provider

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

    async def _client_kwargs(self, cfg: DownstreamServerConfig) -> dict[str, Any]:
        headers: dict[str, str] = {SERVICE_TOKEN_HEADER: cfg.service_token}
        inject_trace_headers(headers)
        if cfg.use_gcp_id_token:
            parsed = urlsplit(cfg.url)
            if not parsed.scheme or not parsed.netloc:
                raise ValueError(f"Invalid downstream URL for GCP ID token audience: {cfg.url!r}")
            audience = f"{parsed.scheme}://{parsed.netloc}"
            provider = (
                self._id_token_provider
                if self._id_token_provider is not None
                else self._id_token_cache.get_token
            )
            id_token = await provider(audience)
            headers["X-Serverless-Authorization"] = f"Bearer {id_token}"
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
                client_kwargs = await self._client_kwargs(server_cfg)
                async with (
                    streamablehttp_client(**client_kwargs) as (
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

    def known_tool_names(self) -> frozenset[str]:
        """Return the set of registered qualified tool names."""
        return frozenset(self._tools.keys())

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
                details={"write_outcome": "not_sent"},
            )

        cfg = self._configs[entry.server_name]
        breaker = self._breakers[entry.server_name]
        call_tool_sent = False

        async def _invoke() -> types.CallToolResult:
            nonlocal call_tool_sent
            client_kwargs = await self._client_kwargs(cfg)
            async with (
                streamablehttp_client(**client_kwargs) as (
                    read_stream,
                    write_stream,
                    _get_session_id,
                ),
                ClientSession(read_stream, write_stream) as session,
            ):
                await session.initialize()
                call_tool_sent = True
                return await session.call_tool(entry.raw_name, arguments)

        try:
            result = await breaker.call(
                lambda: asyncio.wait_for(_invoke(), timeout=cfg.timeout_seconds)
            )
        except GuardrailError as exc:
            self._sync_breaker_metric(entry.server_name, breaker)
            details = dict(exc.details)
            details.setdefault("write_outcome", "unknown" if call_tool_sent else "not_sent")
            raise GuardrailError(
                exc.code,
                exc.message,
                status_code=exc.status_code,
                details=details,
            ) from exc
        except asyncio.CancelledError as exc:
            self._sync_breaker_metric(entry.server_name, breaker)
            outcome = "unknown" if call_tool_sent else "not_sent"
            raise GuardrailError(
                ErrorCode.DOWNSTREAM_ERROR,
                f"Downstream call to '{qualified_name}' was cancelled",
                status_code=502,
                details={
                    "server": entry.server_name,
                    "tool_name": qualified_name,
                    "write_outcome": outcome,
                },
            ) from exc
        except Exception as exc:
            self._sync_breaker_metric(entry.server_name, breaker)
            outcome = "unknown" if call_tool_sent else "not_sent"
            raise GuardrailError(
                ErrorCode.DOWNSTREAM_ERROR,
                f"Downstream call to '{qualified_name}' failed: {exc}",
                status_code=502,
                details={
                    "server": entry.server_name,
                    "tool_name": qualified_name,
                    "write_outcome": outcome,
                },
            ) from exc

        self._sync_breaker_metric(entry.server_name, breaker)

        if result.isError:
            raise GuardrailError(
                ErrorCode.DOWNSTREAM_ERROR,
                _extract_error_message(result),
                status_code=502,
                details={
                    "server": entry.server_name,
                    "tool_name": qualified_name,
                    "write_outcome": "unknown",
                },
            )

        return _extract_call_tool_payload(result)

    async def reconcile_github_write(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Query GitHub MCP server's /internal/reconcile endpoint to check write outcome."""
        cfg = self._configs.get("github")
        if cfg is None:
            return {"status": "not_found"}

        parsed = urlsplit(cfg.url)
        path = parsed.path.rstrip("/")
        if path.endswith("/mcp"):
            path = path[:-4]
        reconcile_url = f"{parsed.scheme}://{parsed.netloc}{path}/internal/reconcile"

        headers: dict[str, str] = {SERVICE_TOKEN_HEADER: cfg.service_token}
        inject_trace_headers(headers)
        if cfg.use_gcp_id_token:
            audience = f"{parsed.scheme}://{parsed.netloc}"
            provider = (
                self._id_token_provider
                if self._id_token_provider is not None
                else self._id_token_cache.get_token
            )
            id_token = await provider(audience)
            headers["X-Serverless-Authorization"] = f"Bearer {id_token}"

        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(cfg.timeout_seconds),
            "follow_redirects": False,
        }
        if cfg.asgi_app is not None:
            client_kwargs["transport"] = httpx.ASGITransport(app=cfg.asgi_app)

        try:
            async with httpx.AsyncClient(**client_kwargs) as client:
                response = await client.post(reconcile_url, headers=headers, json=payload)
        except Exception as exc:
            raise GuardrailError(
                ErrorCode.DOWNSTREAM_ERROR,
                f"GitHub reconciliation request failed: {exc}",
                status_code=502,
            ) from exc

        if response.status_code >= 400:
            raise GuardrailError(
                ErrorCode.DOWNSTREAM_ERROR,
                f"GitHub reconciliation returned HTTP {response.status_code}",
                status_code=502,
            )
        data = response.json()
        return dict(data) if isinstance(data, dict) else {"status": "not_found"}
