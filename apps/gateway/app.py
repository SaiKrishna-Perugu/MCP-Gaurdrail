"""FastAPI application factory wiring north-facing /mcp Streamable HTTP and Control Plane."""

import asyncio
import os
import time
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from typing import Any

import uvicorn
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from opentelemetry import context as otel_context
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from starlette.datastructures import Headers
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from apps.gateway.audit_anchor import build_audit_anchor_service
from apps.gateway.auth import (
    _SYMMETRIC_ALGORITHMS,
    JWTAuthenticator,
    RequestContext,
    extract_bearer_token,
    request_context_var,
)
from apps.gateway.circuit_breaker import create_shared_redis_client
from apps.gateway.downstream.client import DownstreamClientManager
from apps.gateway.downstream.registry import DownstreamServerConfig
from apps.gateway.downstream.tool_lock import load_tool_lock
from apps.gateway.mcp_proxy import create_mcp_server
from apps.gateway.metrics import GatewayMetrics
from apps.gateway.oidc import OIDCClient
from apps.gateway.pagerduty import PagerDutyReceiver
from apps.gateway.policy import PolicyEngine
from apps.gateway.rate_limit import AsyncRateLimiter, build_rate_limiter, validate_redis_url
from apps.gateway.reaper import BackgroundReaper
from apps.gateway.routes_control import build_control_router
from apps.mcp_servers.auth_middleware import resolve_service_token
from apps.shared.config import GatewaySettings, get_settings, validate_metrics_token
from apps.shared.connectors import enabled_connectors
from apps.shared.contracts import (
    MAX_APPROVAL_ID_LEN,
    MAX_CORRELATION_ID_LEN,
    MAX_IDEMPOTENCY_KEY_LEN,
    MAX_INCIDENT_ID_LEN,
    ErrorCode,
    GuardrailError,
    validate_bounded_identifier,
)
from apps.shared.db.engine import (
    create_async_db_engine,
    create_session_factory,
    init_db_schema,
)
from apps.shared.db.repositories import TokenRevocationRepo
from apps.shared.telemetry import (
    configure_tracing,
    correlation_id_var,
    extract_trace_context,
    get_logger,
    shutdown_tracing,
)

logger = get_logger(__name__)


def _default_downstream_configs(settings: GatewaySettings) -> list[DownstreamServerConfig]:
    return [
        DownstreamServerConfig(
            name="logs",
            url=settings.MCP_LOGS_URL,
            service_token=resolve_service_token(
                explicit_token=None,
                env_var="MCP_LOGS_SERVICE_TOKEN",
                settings_token=settings.MCP_LOGS_SERVICE_TOKEN,
                environment=settings.ENVIRONMENT,
            ),
            timeout_seconds=settings.DOWNSTREAM_TIMEOUT_SECONDS,
            use_gcp_id_token=settings.MCP_USE_GCP_ID_TOKEN,
        ),
        DownstreamServerConfig(
            name="github",
            url=settings.MCP_GITHUB_URL,
            service_token=resolve_service_token(
                explicit_token=None,
                env_var="MCP_GITHUB_SERVICE_TOKEN",
                settings_token=settings.MCP_GITHUB_SERVICE_TOKEN,
                environment=settings.ENVIRONMENT,
            ),
            timeout_seconds=settings.DOWNSTREAM_TIMEOUT_SECONDS,
            use_gcp_id_token=settings.MCP_USE_GCP_ID_TOKEN,
        ),
        DownstreamServerConfig(
            name="runbooks",
            url=settings.MCP_RUNBOOKS_URL,
            service_token=resolve_service_token(
                explicit_token=None,
                env_var="MCP_RUNBOOKS_SERVICE_TOKEN",
                settings_token=settings.MCP_RUNBOOKS_SERVICE_TOKEN,
                environment=settings.ENVIRONMENT,
            ),
            timeout_seconds=settings.DOWNSTREAM_TIMEOUT_SECONDS,
            use_gcp_id_token=settings.MCP_USE_GCP_ID_TOKEN,
        ),
    ]


async def _send_json_error(
    scope: Scope,
    receive: Receive,
    send: Send,
    *,
    code: ErrorCode,
    message: str,
    status_code: int,
    details: dict[str, Any] | None = None,
) -> None:
    response = JSONResponse(
        {
            "error": {
                "code": code.value,
                "message": message,
                "details": details or {},
            }
        },
        status_code=status_code,
    )
    await response(scope, receive, send)


class _McpGuardMiddleware:
    """ASGI middleware intercepting /mcp to enforce size limits, JWT auth, and RequestContext."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        authenticator: JWTAuthenticator,
        session_manager: StreamableHTTPSessionManager,
        max_request_bytes: int,
    ) -> None:
        self.app = app
        self._authenticator = authenticator
        self._session_manager = session_manager
        self._max_request_bytes = max_request_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        if path != "/mcp" and not path.startswith("/mcp/"):
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)

        raw_len = headers.get("content-length")
        if raw_len is not None:
            try:
                content_length = int(raw_len)
            except ValueError:
                await _send_json_error(
                    scope,
                    receive,
                    send,
                    code=ErrorCode.VALIDATION_ERROR,
                    message="Invalid Content-Length header",
                    status_code=400,
                )
                return
            if content_length > self._max_request_bytes:
                await _send_json_error(
                    scope,
                    receive,
                    send,
                    code=ErrorCode.PAYLOAD_TOO_LARGE,
                    message=f"Request exceeds MAX_REQUEST_BYTES ({self._max_request_bytes})",
                    status_code=413,
                )
                return

        try:
            token = extract_bearer_token(headers.get("authorization"))
            principal = await self._authenticator.averify_token(token)
        except GuardrailError as exc:
            await _send_json_error(
                scope,
                receive,
                send,
                code=exc.code,
                message=exc.message,
                status_code=exc.status_code,
                details=exc.details,
            )
            return

        body_chunks: list[bytes] = []
        total_bytes = 0
        if str(scope.get("method", "GET")).upper() in ("POST", "PUT", "PATCH"):
            while True:
                message = await receive()
                msg_type = message.get("type")
                if msg_type == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                if isinstance(chunk, bytes) and chunk:
                    total_bytes += len(chunk)
                    if total_bytes > self._max_request_bytes:
                        await _send_json_error(
                            scope,
                            receive,
                            send,
                            code=ErrorCode.PAYLOAD_TOO_LARGE,
                            message=(
                                f"Request body exceeds MAX_REQUEST_BYTES "
                                f"({self._max_request_bytes})"
                            ),
                            status_code=413,
                        )
                        return
                    body_chunks.append(chunk)
                if not message.get("more_body", False):
                    break

        full_body = b"".join(body_chunks)
        body_sent = False

        async def replay_receive() -> Message:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            return await receive()

        try:
            cid_header = headers.get("x-correlation-id")
            if cid_header is not None and (
                any(ord(ch) < 32 or ord(ch) == 127 for ch in cid_header) or cid_header.strip()
            ):
                correlation_id = validate_bounded_identifier(
                    cid_header, MAX_CORRELATION_ID_LEN, "x-correlation-id"
                )
            else:
                correlation_id = f"cid_{uuid.uuid4().hex[:16]}"

            raw_idem = headers.get("idempotency-key")
            idempotency_key = (
                validate_bounded_identifier(raw_idem, MAX_IDEMPOTENCY_KEY_LEN, "idempotency-key")
                if raw_idem is not None
                and (any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_idem) or raw_idem.strip())
                else None
            )

            raw_apr = headers.get("x-approval-id")
            approval_id = (
                validate_bounded_identifier(raw_apr, MAX_APPROVAL_ID_LEN, "x-approval-id")
                if raw_apr is not None
                and (any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_apr) or raw_apr.strip())
                else None
            )

            raw_inc = headers.get("x-incident-id")
            incident_id = (
                validate_bounded_identifier(raw_inc, MAX_INCIDENT_ID_LEN, "x-incident-id")
                if raw_inc is not None
                and (any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_inc) or raw_inc.strip())
                else None
            )
        except GuardrailError as exc:
            await _send_json_error(
                scope,
                receive,
                send,
                code=exc.code,
                message=exc.message,
                status_code=exc.status_code,
                details=exc.details,
            )
            return

        ctx = RequestContext(
            principal=principal,
            correlation_id=correlation_id,
            idempotency_key=idempotency_key,
            approval_id=approval_id,
            incident_id=incident_id,
            jti=principal.jti,
        )

        ctx_token = request_context_var.set(ctx)
        cid_token = correlation_id_var.set(correlation_id)
        otel_ctx = extract_trace_context({k.lower(): v for k, v in headers.items()})
        otel_token = otel_context.attach(otel_ctx)
        try:
            await self._session_manager.handle_request(scope, replay_receive, send)
        finally:
            otel_context.detach(otel_token)
            correlation_id_var.reset(cid_token)
            request_context_var.reset(ctx_token)


def _build_authenticator(cfg: GatewaySettings) -> JWTAuthenticator:
    if cfg.JWT_ALGORITHM in _SYMMETRIC_ALGORITHMS:
        return JWTAuthenticator(
            secret=cfg.require_jwt_secret(),
            algorithm=cfg.JWT_ALGORITHM,
            issuer=cfg.JWT_ISSUER,
            audience=cfg.JWT_AUDIENCE,
            max_token_ttl_seconds=cfg.MAX_TOKEN_TTL_SECONDS,
        )
    return JWTAuthenticator(
        public_key=cfg.JWT_PUBLIC_KEY,
        jwks_url=cfg.JWT_JWKS_URL,
        jwks_cache_ttl_seconds=cfg.JWT_JWKS_CACHE_TTL_SECONDS,
        algorithm=cfg.JWT_ALGORITHM,
        issuer=cfg.JWT_ISSUER,
        audience=cfg.JWT_AUDIENCE,
        max_token_ttl_seconds=cfg.MAX_TOKEN_TTL_SECONDS,
    )


def create_gateway_app(
    *,
    settings: GatewaySettings | None = None,
    session_factory: async_sessionmaker[AsyncSession] | None = None,
    downstream_configs: list[DownstreamServerConfig] | None = None,
    policy: PolicyEngine | None = None,
    rate_limiter: AsyncRateLimiter | None = None,
    authenticator: JWTAuthenticator | None = None,
    metrics: GatewayMetrics | None = None,
    utc_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    monotonic_clock: Callable[[], float] = time.monotonic,
) -> FastAPI:
    """Create the FastAPI MCP Policy Gateway + Control Plane application."""
    cfg = settings if settings is not None else get_settings()
    metrics_auth_token = validate_metrics_token(cfg.METRICS_AUTH_TOKEN)

    active_authenticator = authenticator if authenticator is not None else _build_authenticator(cfg)
    resolved_allowed_repos = cfg.POLICY_ALLOWED_REPOS if cfg.POLICY_ALLOWED_REPOS != "" else None
    active_policy = (
        policy
        if policy is not None
        else PolicyEngine.from_yaml_file(
            cfg.POLICY_PATH,
            allowed_repos=resolved_allowed_repos,
            read_only_mode=cfg.POLICY_READ_ONLY_MODE,
        )
    )
    active_metrics = metrics if metrics is not None else GatewayMetrics()
    owned_rate_limiter = rate_limiter is None
    active_rate_limiter: AsyncRateLimiter = (
        rate_limiter
        if rate_limiter is not None
        else build_rate_limiter(
            cfg,
            limit=active_policy.defaults.rate_limit_rpm,
            monotonic_clock=monotonic_clock,
        )
    )
    effective_lease_seconds = (
        cfg.IDEMPOTENCY_IN_PROGRESS_LEASE_SECONDS
        if cfg.IDEMPOTENCY_IN_PROGRESS_LEASE_SECONDS is not None
        else active_policy.defaults.idempotency_in_progress_lease_seconds
    )

    owned_engine: AsyncEngine | None = None
    if session_factory is None:
        owned_engine = create_async_db_engine(cfg.DATABASE_URL)
        active_session_factory = create_session_factory(owned_engine)
    else:
        active_session_factory = session_factory

    if authenticator is None or not active_authenticator.has_revocation_checker:

        async def _check_revoked(jti: str) -> bool:
            async with active_session_factory() as session:
                return await TokenRevocationRepo(session).is_revoked(jti)

        active_authenticator.set_revocation_checker(_check_revoked)

    oidc_client = OIDCClient.from_settings(cfg)
    if oidc_client is not None:
        oidc_client.check_email_roles(active_policy)

    configs = (
        downstream_configs if downstream_configs is not None else _default_downstream_configs(cfg)
    )
    cb_redis_client: Any | None = None
    if cfg.CIRCUIT_BREAKER_BACKEND == "redis":
        validated_cb_redis_url = validate_redis_url(
            cfg.REDIS_URL,
            backend_env_name="CIRCUIT_BREAKER_BACKEND",
        )
        cb_redis_client = create_shared_redis_client(validated_cb_redis_url)

    downstream = DownstreamClientManager(
        configs,
        metrics=active_metrics,
        clock=monotonic_clock,
        circuit_breaker_backend=cfg.CIRCUIT_BREAKER_BACKEND,
        circuit_breaker_fail_closed=cfg.CIRCUIT_BREAKER_FAIL_CLOSED,
        redis_client=cb_redis_client,
        owns_redis_client=cb_redis_client is not None,
        tool_lock=load_tool_lock(cfg.TOOL_LOCK_PATH),
    )
    anchor_service = build_audit_anchor_service(
        cfg,
        active_session_factory,
        metrics=active_metrics,
        utc_clock=utc_clock,
    )
    reaper = BackgroundReaper(
        active_session_factory,
        metrics=active_metrics,
        interval_seconds=cfg.REAPER_INTERVAL_SECONDS,
        job_retry_base_backoff_seconds=cfg.JOB_RETRY_BASE_BACKOFF_SECONDS,
        anchor_service=anchor_service,
        audit_prune_enabled=cfg.AUDIT_PRUNE_ENABLED,
        audit_retention_days=cfg.AUDIT_RETENTION_DAYS,
        utc_clock=utc_clock,
    )

    mcp_server = create_mcp_server(
        downstream=downstream,
        policy=active_policy,
        session_factory=active_session_factory,
        rate_limiter=active_rate_limiter,
        metrics=active_metrics,
        idempotency_lease_seconds=effective_lease_seconds,
        connectors=enabled_connectors(cfg),
        utc_clock=utc_clock,
        monotonic_clock=monotonic_clock,
    )
    session_manager = StreamableHTTPSessionManager(
        app=mcp_server,
        stateless=True,
        json_response=True,
        max_request_body_size=cfg.MAX_REQUEST_BYTES,
    )

    rediscovery_stop = asyncio.Event()
    rediscovery_task: asyncio.Task[None] | None = None

    async def _rediscovery_loop() -> None:
        while not rediscovery_stop.is_set():
            try:
                await asyncio.wait_for(
                    rediscovery_stop.wait(),
                    timeout=cfg.DOWNSTREAM_REDISCOVERY_INTERVAL_SECONDS,
                )
                break
            except TimeoutError:
                pass
            if rediscovery_stop.is_set():
                break
            try:
                await downstream.refresh_unhealthy_servers()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("downstream_rediscovery_failed", error=str(exc))

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        nonlocal rediscovery_task
        tracing_enabled = bool(
            cfg.OTEL_EXPORTER_OTLP_ENDPOINT and cfg.OTEL_EXPORTER_OTLP_ENDPOINT.strip()
        )
        if tracing_enabled:
            configure_tracing(
                service_name=cfg.OTEL_SERVICE_NAME,
                otlp_endpoint=cfg.OTEL_EXPORTER_OTLP_ENDPOINT,
            )
        try:
            if owned_engine is not None and owned_engine.dialect.name == "sqlite":
                await init_db_schema(owned_engine)
            await downstream.discover_tools(fail_fast=False)
            if cfg.DOWNSTREAM_REDISCOVERY_INTERVAL_SECONDS > 0:
                rediscovery_task = asyncio.create_task(
                    _rediscovery_loop(),
                    name="mcp-guardrail-downstream-rediscovery",
                )
            if cfg.REAPER_ENABLED:
                reaper.start()
            async with session_manager.run():
                yield
        finally:
            rediscovery_stop.set()
            if rediscovery_task is not None:
                rediscovery_task.cancel()
                with suppress(asyncio.CancelledError):
                    await rediscovery_task
                rediscovery_task = None
            await reaper.stop()
            await downstream.aclose()
            if owned_rate_limiter:
                await active_rate_limiter.aclose()
            if owned_engine is not None:
                await owned_engine.dispose()
            if tracing_enabled:
                shutdown_tracing()

    # /docs, /redoc and /openapi.json need no login, so production does not serve them.
    is_production = cfg.ENVIRONMENT.strip().lower() == "production"
    app = FastAPI(
        title="MCP Guardrail Gateway",
        version="0.1.0",
        lifespan=lifespan,
        openapi_url=None if is_production else "/openapi.json",
    )
    app.state.session_factory = active_session_factory
    app.state.downstream = downstream
    app.state.reaper = reaper
    app.state.policy = active_policy
    app.state.metrics = active_metrics
    app.state.authenticator = active_authenticator
    app.state.rate_limiter = active_rate_limiter
    app.state.oidc_client = oidc_client
    app.state.audit_anchor_service = anchor_service

    @app.exception_handler(GuardrailError)
    async def guardrail_error_handler(_request: Request, exc: GuardrailError) -> JSONResponse:
        return JSONResponse(
            {
                "error": {
                    "code": exc.code.value,
                    "message": exc.message,
                    "details": exc.details,
                }
            },
            status_code=exc.status_code,
        )

    app.add_middleware(
        _McpGuardMiddleware,
        authenticator=active_authenticator,
        session_manager=session_manager,
        max_request_bytes=cfg.MAX_REQUEST_BYTES,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.CORS_ALLOWED_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    control_router = build_control_router(
        authenticator=active_authenticator,
        policy=active_policy,
        metrics=active_metrics,
        settings=cfg,
        oidc_client=oidc_client,
        rate_limiter=active_rate_limiter,
        metrics_auth_token=metrics_auth_token,
        alert_webhook_secret=cfg.ALERT_WEBHOOK_SECRET,
        pagerduty=PagerDutyReceiver.from_settings(cfg),
        max_request_bytes=cfg.MAX_REQUEST_BYTES,
        job_default_lease_seconds=cfg.JOB_DEFAULT_LEASE_SECONDS,
        job_default_max_attempts=cfg.JOB_DEFAULT_MAX_ATTEMPTS,
        job_retry_base_backoff_seconds=cfg.JOB_RETRY_BASE_BACKOFF_SECONDS,
        utc_clock=utc_clock,
    )
    app.include_router(control_router)
    return app


if __name__ == "__main__":
    host = os.getenv("GATEWAY_HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run(create_gateway_app(), host=host, port=port)
