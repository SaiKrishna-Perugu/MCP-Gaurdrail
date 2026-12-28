"""Control Plane REST API routes for incidents, HITL approvals, audit chain, and metrics."""

import asyncio
import hashlib
import hmac
import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import parse_qs, urlsplit

import sqlalchemy as sa
from fastapi import APIRouter, Body, Header, Query, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from apps.gateway.auth import (
    ALLOWED_WORKLOAD_ROLES,
    AuthenticationError,
    JWTAuthenticator,
    extract_bearer_token,
    load_workload_clients,
    mint_signed_token,
)
from apps.gateway.findings import load_findings
from apps.gateway.injection_signals import load_injection_warnings, record_injection_signal
from apps.gateway.metrics import GatewayMetrics
from apps.gateway.notifications import (
    claim_notifications,
    finish_notification,
    queue_abandoned_jobs,
    queue_outcome,
)
from apps.gateway.oidc import OIDCClient
from apps.gateway.pagerduty import PagerDutyReceiver
from apps.gateway.policy import PolicyEngine
from apps.gateway.rate_limit import AsyncRateLimiter, RateLimiter, RedisRateLimiter
from apps.shared.config import GatewaySettings, get_settings, validate_metrics_token
from apps.shared.connectors import (
    SERVICENOW,
    SERVICENOW_ALERT_ID_RE,
    SERVICENOW_ALERT_PREFIX,
    enabled_connectors,
)
from apps.shared.contracts import (
    MAX_APPROVAL_ID_LEN,
    MAX_CORRELATION_ID_LEN,
    MAX_DEDUPE_KEY_LEN,
    MAX_DESCRIPTION_LEN,
    MAX_ERROR_MSG_LEN,
    MAX_INCIDENT_ID_LEN,
    MAX_JTI_LEN,
    MAX_REASON_LEN,
    MAX_SERVICE_LEN,
    MAX_THREAD_ID_LEN,
    MAX_TITLE_LEN,
    MAX_WORKER_ID_LEN,
    AgentJobDTO,
    AgentJobStatus,
    AlertIntakeResponse,
    ApprovalDTO,
    ApprovalFindingsDTO,
    ApprovalStatus,
    ErrorCode,
    GuardrailError,
    IncidentDTO,
    NotificationDTO,
    Principal,
    ToolCallAuditRecord,
    validate_bounded_identifier,
)
from apps.shared.db.models import (
    AgentJob,
    Approval,
    AuditAnchor,
    AuditEvent,
    Incident,
    RevokedToken,
)
from apps.shared.db.repositories import (
    AgentJobRepo,
    ApprovalRepo,
    AuditAnchorRepo,
    AuditRepo,
    BudgetRepo,
    IncidentRepo,
    TokenRevocationRepo,
)
from apps.shared.injection import InjectionScanResult, sanitize_and_wrap_untrusted
from apps.shared.redaction import redact_value

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_ALLOWED_STATIC_FILES: dict[str, tuple[str, str]] = {
    "/ui": ("control_plane.html", "text/html; charset=utf-8"),
    "/ui/control_plane.js": ("control_plane.js", "application/javascript; charset=utf-8"),
    "/ui/control_plane.css": ("control_plane.css", "text/css; charset=utf-8"),
}
_UI_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _load_static_assets() -> dict[str, tuple[bytes, str]]:
    loaded: dict[str, tuple[bytes, str]] = {}
    for route_path, (filename, media_type) in _ALLOWED_STATIC_FILES.items():
        asset_path = _STATIC_DIR / filename
        loaded[route_path] = (asset_path.read_bytes(), media_type)
    return loaded


_PRELOADED_STATIC_ASSETS: dict[str, tuple[bytes, str]] = _load_static_assets()


class CreateIncidentRequest(BaseModel):
    """Request body for creating a tracked incident."""

    model_config = ConfigDict(extra="forbid")

    service: str = Field(
        min_length=1,
        max_length=MAX_SERVICE_LEN,
        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$",
    )
    severity: Literal["sev1", "sev2", "sev3", "sev4"]
    title: str = Field(min_length=1, max_length=MAX_TITLE_LEN)
    description: str = Field(min_length=1, max_length=MAX_DESCRIPTION_LEN)


class ApprovalDecisionRequest(BaseModel):
    """Optional rationale body when approving or rejecting an HITL request."""

    reason: str | None = Field(default=None, max_length=MAX_REASON_LEN)


class AuditVerifyResponse(BaseModel):
    """Cryptographic audit chain verification result."""

    valid: bool
    checked_count: int
    broken_seq: int | None = None
    tenant_id: str


class AuditAnchorDTO(BaseModel):
    """WORM-anchored audit chain checkpoint record."""

    id: str
    tenant_id: str
    first_seq: int
    last_seq: int
    head_hash: str
    previous_anchor_hash: str
    anchor_hash: str
    sink_backend: str
    anchor_uri: str
    anchored_at: datetime


class AuditAnchorTriggerResponse(BaseModel):
    """Result of triggering an on-demand WORM audit anchor for a tenant."""

    anchored: bool
    tenant_id: str
    anchor: AuditAnchorDTO | None = None


class ReportUsageRequest(BaseModel):
    """Request body for reporting LLM token and cost usage on an incident."""

    prompt_tokens: int = Field(ge=0, le=100_000_000)
    completion_tokens: int = Field(ge=0, le=100_000_000)
    cost_microusd: int = Field(ge=0, le=100_000_000)


class BudgetUsageResponse(BaseModel):
    """Per-incident tool call and LLM cost budget usage summary."""

    incident_id: str
    tenant_id: str
    tool_calls_count: int
    llm_input_tokens: int
    llm_output_tokens: int
    cost_microusd: int
    max_tool_calls: int
    max_cost_microusd: int
    cost_cap_exceeded: bool
    daily_agent_cost_cap_exceeded: bool = False
    daily_tenant_cost_cap_exceeded: bool = False


class CreateAlertRequest(BaseModel):
    """Request body for alert webhook intake creating an incident and triage job."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str | None = Field(default=None, min_length=1, max_length=MAX_DEDUPE_KEY_LEN)
    service: str = Field(
        min_length=1,
        max_length=MAX_SERVICE_LEN,
        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$",
    )
    severity: Literal["sev1", "sev2", "sev3", "sev4"]
    title: str = Field(min_length=1, max_length=MAX_TITLE_LEN)
    description: str = Field(min_length=1, max_length=MAX_DESCRIPTION_LEN)
    repo: str | None = Field(default=None, min_length=1, max_length=256)
    pr_number: int | None = Field(default=None, ge=1)
    trace_id: str | None = Field(default=None, min_length=1, max_length=128)
    require_remediation_write: bool = False
    max_steps: int = Field(default=8, ge=1, le=20)


class ClaimJobRequest(BaseModel):
    """Worker request to claim the next eligible job."""

    model_config = ConfigDict(extra="forbid")

    worker_id: str = Field(min_length=1, max_length=MAX_WORKER_ID_LEN)
    lease_seconds: int | None = Field(default=None, ge=10, le=600)


class HeartbeatJobRequest(BaseModel):
    """Worker request to extend an active job lease."""

    model_config = ConfigDict(extra="forbid")

    worker_id: str = Field(min_length=1, max_length=MAX_WORKER_ID_LEN)
    lease_seconds: int | None = Field(default=None, ge=10, le=600)


class CompleteJobRequest(BaseModel):
    """Worker request reporting completion or HITL pause of a claimed job."""

    model_config = ConfigDict(extra="forbid")

    worker_id: str = Field(min_length=1, max_length=MAX_WORKER_ID_LEN)
    outcome: Literal["completed", "awaiting_approval", "budget_exceeded", "max_steps_reached"]
    thread_id: str = Field(min_length=1, max_length=MAX_THREAD_ID_LEN)
    pending_approval_id: str | None = Field(
        default=None, min_length=1, max_length=MAX_APPROVAL_ID_LEN
    )
    result_json: dict[str, Any] | None = None


class FailJobRequest(BaseModel):
    """Worker request reporting an execution failure for retry or dead-letter."""

    model_config = ConfigDict(extra="forbid")

    worker_id: str = Field(min_length=1, max_length=MAX_WORKER_ID_LEN)
    error_message: str = Field(min_length=1, max_length=MAX_ERROR_MSG_LEN)


class ClaimNotificationsRequest(BaseModel):
    """Worker request for messages that are ready to send."""

    model_config = ConfigDict(extra="forbid")

    worker_id: str = Field(min_length=1, max_length=MAX_WORKER_ID_LEN)
    limit: int = Field(default=10, ge=1, le=50)


class FinishNotificationRequest(BaseModel):
    """Worker report on one message. No error means that it was sent."""

    model_config = ConfigDict(extra="forbid")

    worker_id: str = Field(min_length=1, max_length=MAX_WORKER_ID_LEN)
    error: str | None = Field(default=None, min_length=1, max_length=MAX_ERROR_MSG_LEN)


class RevokeTokenRequest(BaseModel):
    """Request body for revoking the caller's or another principal's JWT jti."""

    model_config = ConfigDict(extra="forbid")

    jti: str | None = None
    reason: str | None = Field(default=None, max_length=MAX_REASON_LEN)
    expires_at: datetime | None = None


class RevokedTokenDTO(BaseModel):
    """Revoked JWT token identifier record."""

    jti: str
    tenant_id: str
    revoked_by: str
    reason: str | None = None
    expires_at: datetime
    revoked_at: datetime


class RevokeTokenResponse(BaseModel):
    """Response returned when a JWT jti has been revoked."""

    jti: str
    tenant_id: str
    revoked_by: str
    revoked_at: datetime
    expires_at: datetime


_CONSTANT_TIME_PAD = hashlib.sha256(b"mcp-guardrail-constant-time-padding").hexdigest()
_COOKIE_MUTATION_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _extract_origin_from_url(raw_url: str) -> str | None:
    cleaned = raw_url.strip()
    if not cleaned or cleaned.lower() == "null":
        return None
    parsed = urlsplit(cleaned)
    if not parsed.scheme or not parsed.netloc:
        return None
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def _to_incident_dto(inc: Incident) -> IncidentDTO:
    return IncidentDTO(
        id=inc.id,
        tenant_id=inc.tenant_id,
        service=inc.service,
        severity=inc.severity,
        title=inc.title,
        description=inc.description,
        status=inc.status,
        created_by=inc.created_by,
        triage_report=inc.triage_report,
        created_at=inc.created_at,
        updated_at=inc.updated_at,
    )


def _scan_incident_text(title: str, description: str) -> tuple[str, str, InjectionScanResult]:
    """Scan text from outside. The words are kept, but fake chat markers are removed."""
    wrapped, scan = sanitize_and_wrap_untrusted(
        {"title": title, "description": description}, source="alert"
    )
    content = wrapped["content"]
    return content["title"][:MAX_TITLE_LEN], content["description"][:MAX_DESCRIPTION_LEN], scan


async def _to_approval_dtos(session: AsyncSession, items: list[Approval]) -> list[ApprovalDTO]:
    """Add what the reviewer should know: suspicious text seen in the same incident."""
    if not items:
        return []
    warnings = await load_injection_warnings(
        session, items[0].tenant_id, [item.incident_id for item in items]
    )
    dtos = [_to_approval_dto(item) for item in items]
    for dto in dtos:
        dto.injection_warnings = warnings.get(dto.incident_id or "", [])
    return dtos


def _to_approval_dto(apr: Approval) -> ApprovalDTO:
    return ApprovalDTO(
        id=apr.id,
        tenant_id=apr.tenant_id,
        incident_id=apr.incident_id,
        requested_by=apr.requested_by,
        tool_name=apr.tool_name,
        tool_schema_hash=apr.tool_schema_hash,
        args_hash=apr.args_hash,
        args_redacted=apr.args_redacted,
        risk_level=apr.risk_level,
        status=apr.status,
        approved_by=apr.approved_by,
        reason=apr.reason,
        expires_at=apr.expires_at,
        consumed_at=apr.consumed_at,
        created_at=apr.created_at,
        updated_at=apr.updated_at,
    )


def _to_audit_dto(ev: AuditEvent) -> ToolCallAuditRecord:
    return ToolCallAuditRecord(
        id=ev.id,
        seq=ev.seq,
        tenant_id=ev.tenant_id,
        event_type=ev.event_type,
        actor_sub=ev.actor_sub,
        tool_name=ev.tool_name,
        args_hash=ev.args_hash,
        decision=ev.decision,
        policy_rule_id=ev.policy_rule_id,
        correlation_id=ev.correlation_id,
        payload_redacted=ev.payload_redacted,
        prev_hash=ev.prev_hash,
        event_hash=ev.event_hash,
        created_at=ev.created_at,
    )


def _to_anchor_dto(anchor: AuditAnchor) -> AuditAnchorDTO:
    return AuditAnchorDTO(
        id=anchor.id,
        tenant_id=anchor.tenant_id,
        first_seq=anchor.first_seq,
        last_seq=anchor.last_seq,
        head_hash=anchor.head_hash,
        previous_anchor_hash=anchor.previous_anchor_hash,
        anchor_hash=anchor.anchor_hash,
        sink_backend=anchor.sink_backend,
        anchor_uri=anchor.anchor_uri,
        anchored_at=anchor.anchored_at,
    )


def _to_job_dto(job: AgentJob) -> AgentJobDTO:
    return AgentJobDTO(
        id=job.id,
        tenant_id=job.tenant_id,
        incident_id=job.incident_id,
        job_type=job.job_type,
        status=job.status,
        thread_id=job.thread_id,
        approval_id=job.approval_id,
        approval_decision=job.approval_decision,
        dedupe_key=job.dedupe_key,
        payload_json=job.payload_json,
        result_json=job.result_json,
        error_message=job.error_message,
        claimed_by=job.claimed_by,
        lease_expires_at=job.lease_expires_at,
        attempts=job.attempts,
        max_attempts=job.max_attempts,
        available_at=job.available_at,
        created_at=job.created_at,
        updated_at=job.updated_at,
    )


def _alert_dedupe_key(alert_id: str) -> str:
    prefixed = f"alert:{alert_id}"
    if len(prefixed) <= MAX_DEDUPE_KEY_LEN:
        return prefixed
    digest = hashlib.sha256(alert_id.encode("utf-8")).hexdigest()[:56]
    return f"alert:sha256:{digest}"


def _verify_alert_signature(raw_body: bytes, signature_header: str | None, secret: str) -> None:
    if not signature_header or not signature_header.startswith("sha256="):
        raise GuardrailError(
            ErrorCode.UNAUTHORIZED,
            "Missing or malformed X-Alert-Signature header",
            status_code=401,
        )
    provided_hex = signature_header[len("sha256=") :].strip().lower()
    if len(provided_hex) != 64 or any(ch not in "0123456789abcdef" for ch in provided_hex):
        raise GuardrailError(
            ErrorCode.UNAUTHORIZED,
            "Malformed X-Alert-Signature hex digest",
            status_code=401,
        )
    expected_hex = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided_hex, expected_hex):
        raise GuardrailError(
            ErrorCode.UNAUTHORIZED,
            "Invalid X-Alert-Signature",
            status_code=401,
        )


def _worker_claimed_by(principal: Principal, worker_id: str) -> str:
    cleaned = validate_bounded_identifier(worker_id, MAX_WORKER_ID_LEN, "worker_id")
    return f"{principal.sub}:{cleaned}"[:128]


def _extract_triage_report(redacted_result: dict[str, Any] | None) -> dict[str, Any] | None:
    if redacted_result is None:
        return None
    maybe_report = redacted_result.get("report")
    if isinstance(maybe_report, dict):
        return maybe_report
    if "report" not in redacted_result:
        return redacted_result
    return None


async def _maybe_enqueue_resume_job(
    session: AsyncSession,
    *,
    principal: Principal,
    approval: Approval,
    decision: Literal["approved", "rejected"],
    reason: str | None,
    correlation_id: str,
    max_attempts: int,
    now: datetime,
) -> None:
    job_repo = AgentJobRepo(session)
    awaiting_job = await job_repo.find_awaiting_job_for_approval(
        principal.tenant_id,
        approval.id,
        incident_id=approval.incident_id,
    )
    if awaiting_job is None:
        return
    resume_job, resume_created = await job_repo.enqueue_resume_job(
        tenant_id=principal.tenant_id,
        incident_id=awaiting_job.incident_id,
        thread_id=awaiting_job.thread_id,
        approval_id=approval.id,
        approval_decision=decision,
        payload_json={
            "approval_id": approval.id,
            "decision": decision,
            "reason": reason or "",
            "approved_by": principal.sub,
            "correlation_id": correlation_id,
        },
        max_attempts=max_attempts,
        now=now,
    )
    await job_repo.mark_superseded_by_resume(
        awaiting_job.id,
        principal.tenant_id,
        resume_job.id,
        decision,
        now=now,
    )
    if resume_created:
        await AuditRepo(session).append_event(
            tenant_id=principal.tenant_id,
            event_type="job_enqueued",
            actor_sub=principal.sub,
            correlation_id=correlation_id,
            decision="allowed",
            payload={
                "job_id": resume_job.id,
                "job_type": resume_job.job_type,
                "incident_id": resume_job.incident_id,
                "thread_id": resume_job.thread_id,
                "approval_id": approval.id,
                "approval_decision": decision,
                "supersedes_job_id": awaiting_job.id,
            },
            now=now,
        )


def build_control_router(
    *,
    authenticator: JWTAuthenticator,
    policy: PolicyEngine,
    metrics: GatewayMetrics,
    settings: GatewaySettings | None = None,
    oidc_client: OIDCClient | None = None,
    rate_limiter: AsyncRateLimiter | None = None,
    metrics_auth_token: str | None = None,
    alert_webhook_secret: str | None = None,
    pagerduty: PagerDutyReceiver | None = None,
    max_request_bytes: int = 262144,
    job_default_lease_seconds: int = 120,
    job_default_max_attempts: int = 3,
    job_retry_base_backoff_seconds: int = 5,
    utc_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> APIRouter:
    """Build the FastAPI APIRouter for Control Plane, auth, and Prometheus metrics."""
    router = APIRouter()
    cfg = settings if settings is not None else get_settings()
    validated_metrics_token = validate_metrics_token(metrics_auth_token)
    workload_clients = load_workload_clients(cfg)
    connectors = enabled_connectors(cfg)
    fallback_rate_limiter = RateLimiter(limit=policy.defaults.rate_limit_rpm)
    allowed_origins = {
        origin.strip().rstrip("/").lower()
        for origin in cfg.CORS_ALLOWED_ORIGINS
        if origin and origin.strip()
    }
    # Behind a TLS-terminating proxy the app sees http, so the browser's https origin never
    # matches the request URL. The registered redirect URL states the real public origin.
    if oidc_client is not None:
        allowed_origins.add(oidc_client.public_origin)
    cookie_secure = (
        cfg.OIDC_COOKIE_SECURE
        if cfg.OIDC_COOKIE_SECURE is not None
        else (cfg.ENVIRONMENT.strip().lower() == "production")
    )

    def _get_rate_limiter(request: Request) -> AsyncRateLimiter:
        if rate_limiter is not None:
            return rate_limiter
        app_limiter = getattr(request.app.state, "rate_limiter", None)
        if app_limiter is not None:
            return app_limiter  # type: ignore[no-any-return]
        return fallback_rate_limiter

    def _validate_cookie_csrf(request: Request) -> None:
        if request.method.upper() not in _COOKIE_MUTATION_METHODS:
            return
        if not (request.headers.get("x-requested-with") or "").strip():
            raise GuardrailError(
                ErrorCode.FORBIDDEN,
                "Missing required X-Requested-With header for cookie-authenticated request",
                status_code=403,
            )
        raw_origin = (request.headers.get("origin") or "").strip()
        if raw_origin:
            candidate_origin = _extract_origin_from_url(raw_origin)
        else:
            raw_referer = (request.headers.get("referer") or "").strip()
            candidate_origin = _extract_origin_from_url(raw_referer) if raw_referer else None

        req_origin = f"{request.url.scheme.lower()}://{request.url.netloc.lower()}"
        if candidate_origin is None or (
            candidate_origin != req_origin and candidate_origin not in allowed_origins
        ):
            raise GuardrailError(
                ErrorCode.FORBIDDEN,
                "Origin or Referer validation failed for cookie-authenticated request",
                status_code=403,
            )

    async def _authenticate(
        request: Request, authorization: str | None
    ) -> tuple[Principal, Literal["bearer", "cookie"]]:
        if authorization is not None:
            token = extract_bearer_token(authorization)
            return await authenticator.averify_token(token), "bearer"

        cookie_token = (request.cookies.get(cfg.OIDC_SESSION_COOKIE_NAME) or "").strip()
        if cookie_token:
            _validate_cookie_csrf(request)
            return await authenticator.averify_token(cookie_token), "cookie"

        raise GuardrailError(
            ErrorCode.UNAUTHORIZED,
            "Missing Authorization header or session cookie",
            status_code=401,
        )

    def _require_permission(principal: Principal, permission: str) -> None:
        if not policy.has_control_plane_permission(principal, permission):
            raise GuardrailError(
                ErrorCode.FORBIDDEN,
                f"Caller lacks control-plane permission '{permission}'",
                status_code=403,
            )

    def _correlation(x_correlation_id: str | None) -> str:
        if x_correlation_id is not None and (
            any(ord(ch) < 32 or ord(ch) == 127 for ch in x_correlation_id)
            or x_correlation_id.strip()
        ):
            return validate_bounded_identifier(
                x_correlation_id, MAX_CORRELATION_ID_LEN, "x-correlation-id"
            )
        return f"cid_{uuid.uuid4().hex[:16]}"

    @router.get("/health")
    @router.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "mcp-guardrail-gateway"}

    @router.get("/readyz")
    async def readyz(request: Request) -> JSONResponse:
        probe_timeout = cfg.READY_PROBE_TIMEOUT_SECONDS
        session_factory = request.app.state.session_factory
        db_status = "degraded"
        try:
            async with asyncio.timeout(probe_timeout):
                async with session_factory() as s:
                    await s.execute(sa.text("SELECT 1"))
            db_status = "ok"
        except Exception:
            db_status = "degraded"

        rate_limit_uses_redis = cfg.RATE_LIMIT_BACKEND.strip().lower() == "redis"
        cb_uses_redis = cfg.CIRCUIT_BREAKER_BACKEND.strip().lower() == "redis"
        redis_status: str
        if not rate_limit_uses_redis and not cb_uses_redis:
            redis_status = "skipped"
        else:
            redis_ok = True
            probed_any = False
            try:
                async with asyncio.timeout(probe_timeout):
                    if rate_limit_uses_redis:
                        active_limiter = _get_rate_limiter(request)
                        if isinstance(active_limiter, RedisRateLimiter):
                            probed_any = True
                            if not await active_limiter.ping():
                                redis_ok = False
                    if cb_uses_redis:
                        downstream_mgr = getattr(request.app.state, "downstream", None)
                        if downstream_mgr is not None:
                            cb_ping = await downstream_mgr.ping_redis()
                            if cb_ping is not None:
                                probed_any = True
                                if not cb_ping:
                                    redis_ok = False
            except Exception:
                redis_ok = False
            redis_status = "ok" if (probed_any and redis_ok) else "degraded"

        redis_fail_closed = (rate_limit_uses_redis and cfg.RATE_LIMIT_FAIL_CLOSED) or (
            cb_uses_redis and cfg.CIRCUIT_BREAKER_FAIL_CLOSED
        )
        redis_ready = redis_status != "degraded" or not redis_fail_closed

        downstream_mgr = getattr(request.app.state, "downstream", None)
        downstream_status: dict[str, str] = {}
        configured_servers = (
            len(downstream_mgr.get_server_health()) if downstream_mgr is not None else 0
        )
        if downstream_mgr is not None:
            try:
                downstream_status = await downstream_mgr.check_readiness(
                    timeout_seconds=probe_timeout
                )
            except Exception:
                downstream_status = {
                    name: "degraded" for name in downstream_mgr.get_server_health()
                }

        if configured_servers == 0:
            downstream_ready = True
        elif not downstream_status:
            downstream_ready = False
        elif cfg.READY_REQUIRE_ALL_DOWNSTREAM:
            downstream_ready = all(state == "ok" for state in downstream_status.values())
        else:
            downstream_ready = any(state == "ok" for state in downstream_status.values())

        is_ready = (db_status == "ok") and redis_ready and downstream_ready
        return JSONResponse(
            status_code=200 if is_ready else 503,
            content={
                "status": "ready" if is_ready else "not_ready",
                "checks": {
                    "database": db_status,
                    "redis": redis_status,
                    "downstream_servers": downstream_status,
                },
            },
        )

    @router.get("/v1/auth/config")
    async def auth_config() -> dict[str, Any]:
        return {
            "oidc_enabled": oidc_client is not None,
            "login_url": "/v1/auth/oidc/login" if oidc_client is not None else None,
            "max_token_ttl_seconds": cfg.MAX_TOKEN_TTL_SECONDS,
        }

    @router.get("/v1/auth/me")
    async def auth_me(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        principal, auth_mode = await _authenticate(request, authorization)
        return {
            "sub": principal.sub,
            "tenant_id": principal.tenant_id,
            "roles": principal.roles,
            "email": principal.email,
            "jti": principal.jti,
            "auth_mode": auth_mode,
        }

    @router.get("/v1/auth/oidc/login")
    async def oidc_login(request: Request, moved: bool = Query(default=False)) -> RedirectResponse:
        client_ip = request.client.host if request.client and request.client.host else "unknown"
        await _get_rate_limiter(request).check_or_raise("oidc", client_ip)
        if oidc_client is None:
            raise GuardrailError(
                ErrorCode.NOT_FOUND,
                "OIDC SSO is not configured",
                status_code=404,
            )
        # The state cookie must be set on the host the provider sends the browser back to.
        public_host = urlsplit(oidc_client.public_origin).netloc
        if not moved and request.url.netloc.lower() != public_host:
            return RedirectResponse(
                url=f"{oidc_client.public_origin}/v1/auth/oidc/login?moved=1", status_code=302
            )
        authorize_url, signed_state_cookie = await oidc_client.build_authorization_redirect()
        resp = RedirectResponse(url=authorize_url, status_code=302)
        resp.set_cookie(
            key=cfg.OIDC_STATE_COOKIE_NAME,
            value=signed_state_cookie,
            max_age=300,
            path="/v1/auth/oidc/callback",
            httponly=True,
            samesite="lax",
            secure=cookie_secure,
        )
        return resp

    @router.get("/v1/auth/oidc/callback")
    async def oidc_callback(
        request: Request,
        code: str | None = Query(default=None),
        state: str | None = Query(default=None),
        error: str | None = Query(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> RedirectResponse:
        if oidc_client is None:
            raise GuardrailError(
                ErrorCode.NOT_FOUND,
                "OIDC SSO is not configured",
                status_code=404,
            )
        if error is not None and error.strip():
            raise AuthenticationError(f"OIDC authorization failed: {error.strip()[:128]}")
        if not code or not code.strip() or not state or not state.strip():
            raise AuthenticationError("Missing OIDC authorization code or state")

        state_cookie = (request.cookies.get(cfg.OIDC_STATE_COOKIE_NAME) or "").strip()
        state_payload = oidc_client.verify_state_cookie(state_cookie, state)
        identity = await oidc_client.exchange_code_and_verify_id_token(
            code=code.strip(),
            code_verifier=str(state_payload["code_verifier"]),
            expected_nonce=str(state_payload["nonce"]),
            policy=policy,
        )

        ttl = min(cfg.OIDC_SESSION_TTL_SECONDS, cfg.MAX_TOKEN_TTL_SECONDS)
        session_jwt = mint_signed_token(
            cfg,
            sub=str(identity["sub"]),
            tenant_id=str(identity["tenant_id"]),
            roles=list(identity["roles"]),
            ttl_seconds=ttl,
            email=identity.get("email"),
        )
        cid = _correlation(x_correlation_id)
        now = utc_clock()
        session_factory = request.app.state.session_factory
        async with session_factory() as session:
            await AuditRepo(session).append_event(
                tenant_id=str(identity["tenant_id"]),
                event_type="oidc_login",
                actor_sub=str(identity["sub"]),
                correlation_id=cid,
                decision="allowed",
                payload={
                    "roles": list(identity["roles"]),
                    "ttl_seconds": ttl,
                },
                now=now,
            )
            await session.commit()

        resp = RedirectResponse(url="/ui", status_code=302)
        resp.delete_cookie(
            key=cfg.OIDC_STATE_COOKIE_NAME,
            path="/v1/auth/oidc/callback",
            httponly=True,
            samesite="lax",
            secure=cookie_secure,
        )
        resp.set_cookie(
            key=cfg.OIDC_SESSION_COOKIE_NAME,
            value=session_jwt,
            max_age=ttl,
            path="/",
            httponly=True,
            samesite="lax",
            secure=cookie_secure,
        )
        return resp

    @router.post("/v1/auth/logout")
    async def auth_logout(
        request: Request,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> JSONResponse:
        principal: Principal | None = None
        try:
            principal, _ = await _authenticate(request, authorization)
        except GuardrailError as exc:
            if exc.status_code != 401:
                raise
            principal = None

        if principal is not None and principal.jti:
            now = utc_clock()
            exp_at = principal.token_exp or (now + timedelta(seconds=cfg.MAX_TOKEN_TTL_SECONDS))
            cid = _correlation(x_correlation_id)
            session_factory = request.app.state.session_factory
            async with session_factory() as session:
                await TokenRevocationRepo(session).revoke(
                    principal.jti,
                    principal.tenant_id,
                    principal.sub,
                    exp_at,
                    reason="logout",
                    now=now,
                )
                await AuditRepo(session).append_event(
                    tenant_id=principal.tenant_id,
                    event_type="token_revoked",
                    actor_sub=principal.sub,
                    correlation_id=cid,
                    decision="allowed",
                    payload={
                        "jti": principal.jti,
                        "revoked_by": principal.sub,
                        "reason": "logout",
                    },
                    now=now,
                )
                await session.commit()

        resp = JSONResponse({"logged_out": True})
        resp.set_cookie(
            key=cfg.OIDC_SESSION_COOKIE_NAME,
            value="",
            max_age=0,
            expires=0,
            path="/",
            httponly=True,
            samesite="lax",
            secure=cookie_secure,
        )
        return resp

    @router.post("/v1/auth/revoke", response_model=RevokeTokenResponse)
    async def revoke_token(
        body: RevokeTokenRequest,
        request: Request,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> RevokeTokenResponse:
        principal, _ = await _authenticate(request, authorization)
        now = utc_clock()
        cid = _correlation(x_correlation_id)

        if body.jti is None or body.jti == principal.jti:
            if not principal.jti:
                raise GuardrailError(
                    ErrorCode.VALIDATION_ERROR,
                    "Caller token does not contain a jti claim",
                    status_code=400,
                )
            target_jti = principal.jti
            default_exp = principal.token_exp or (
                now + timedelta(seconds=cfg.MAX_TOKEN_TTL_SECONDS)
            )
        else:
            _require_permission(principal, "auth:revoke")
            target_jti = validate_bounded_identifier(body.jti, MAX_JTI_LEN, "jti")
            default_exp = now + timedelta(seconds=cfg.MAX_TOKEN_TTL_SECONDS)

        exp_at = body.expires_at if body.expires_at is not None else default_exp
        session_factory = request.app.state.session_factory
        async with session_factory() as session:
            record: RevokedToken = await TokenRevocationRepo(session).revoke(
                target_jti,
                principal.tenant_id,
                principal.sub,
                exp_at,
                reason=body.reason,
                now=now,
            )
            await AuditRepo(session).append_event(
                tenant_id=principal.tenant_id,
                event_type="token_revoked",
                actor_sub=principal.sub,
                correlation_id=cid,
                decision="allowed",
                payload={
                    "jti": record.jti,
                    "revoked_by": principal.sub,
                    "reason": body.reason,
                },
                now=now,
            )
            await session.commit()
            return RevokeTokenResponse(
                jti=record.jti,
                tenant_id=record.tenant_id,
                revoked_by=record.revoked_by,
                revoked_at=record.revoked_at,
                expires_at=record.expires_at,
            )

    @router.get("/v1/auth/revoked", response_model=list[RevokedTokenDTO])
    async def list_revoked_tokens(
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
        authorization: str | None = Header(default=None),
    ) -> list[RevokedTokenDTO]:
        principal, _ = await _authenticate(request, authorization)
        _require_permission(principal, "auth:revoke")
        session_factory = request.app.state.session_factory
        async with session_factory() as session:
            items = await TokenRevocationRepo(session).list_revoked(
                principal.tenant_id, limit=limit
            )
            return [
                RevokedTokenDTO(
                    jti=item.jti,
                    tenant_id=item.tenant_id,
                    revoked_by=item.revoked_by,
                    reason=item.reason,
                    expires_at=item.expires_at,
                    revoked_at=item.revoked_at,
                )
                for item in items
            ]

    @router.post("/v1/auth/token")
    async def issue_workload_token(
        request: Request,
        x_correlation_id: str | None = Header(default=None),
    ) -> JSONResponse:
        raw_len = request.headers.get("content-length")
        if raw_len is not None:
            try:
                if int(raw_len) > max_request_bytes:
                    raise GuardrailError(
                        ErrorCode.PAYLOAD_TOO_LARGE,
                        f"Request body exceeds MAX_REQUEST_BYTES ({max_request_bytes})",
                        status_code=413,
                    )
            except ValueError as exc:
                raise GuardrailError(
                    ErrorCode.VALIDATION_ERROR,
                    "Invalid Content-Length header",
                    status_code=400,
                ) from exc

        raw_body = await request.body()
        if len(raw_body) > max_request_bytes:
            raise GuardrailError(
                ErrorCode.PAYLOAD_TOO_LARGE,
                f"Request body exceeds MAX_REQUEST_BYTES ({max_request_bytes})",
                status_code=413,
            )

        content_type = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
        params: dict[str, Any]
        if content_type == "application/json":
            try:
                parsed_json = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise GuardrailError(
                    ErrorCode.VALIDATION_ERROR,
                    "Invalid JSON token request body",
                    status_code=400,
                ) from exc
            if not isinstance(parsed_json, dict):
                raise GuardrailError(
                    ErrorCode.VALIDATION_ERROR,
                    "Token request body must be a JSON object",
                    status_code=400,
                )
            params = parsed_json
        elif content_type == "application/x-www-form-urlencoded":
            try:
                parsed_form = parse_qs(raw_body.decode("utf-8"), keep_blank_values=True)
            except UnicodeDecodeError as exc:
                raise GuardrailError(
                    ErrorCode.VALIDATION_ERROR,
                    "Invalid form-encoded token request body",
                    status_code=400,
                ) from exc
            params = {k: v[0] if v else "" for k, v in parsed_form.items()}
        else:
            raise GuardrailError(
                ErrorCode.VALIDATION_ERROR,
                "Unsupported Content-Type; use application/x-www-form-urlencoded "
                "or application/json",
                status_code=400,
            )

        grant_type = params.get("grant_type")
        raw_client_id = params.get("client_id")
        raw_client_secret = params.get("client_secret")

        client_id = raw_client_id if isinstance(raw_client_id, str) else ""
        client_secret = raw_client_secret if isinstance(raw_client_secret, str) else ""
        client_ip = request.client.host if request.client and request.client.host else "unknown"
        rate_key = client_id.strip()[:128] or client_ip
        await _get_rate_limiter(request).check_or_raise("auth_token", rate_key)

        if grant_type != "client_credentials":
            raise GuardrailError(
                ErrorCode.VALIDATION_ERROR,
                "Unsupported grant_type; expected 'client_credentials'",
                status_code=400,
            )

        matched_client = workload_clients.get(client_id)
        expected_secret = (
            matched_client.client_secret if matched_client is not None else _CONSTANT_TIME_PAD
        )
        secret_ok = hmac.compare_digest(
            client_secret.encode("utf-8"), expected_secret.encode("utf-8")
        )
        if matched_client is None or not client_id or not client_secret or not secret_ok:
            raise AuthenticationError("Invalid workload client credentials")

        if not matched_client.roles or not set(matched_client.roles).issubset(
            ALLOWED_WORKLOAD_ROLES
        ):
            raise GuardrailError(
                ErrorCode.FORBIDDEN,
                "Workload client roles are not permitted",
                status_code=403,
            )

        ttl = min(cfg.AGENT_TOKEN_TTL_SECONDS, cfg.MAX_TOKEN_TTL_SECONDS)
        token = mint_signed_token(
            cfg,
            sub=matched_client.sub,
            tenant_id=matched_client.tenant_id,
            roles=matched_client.roles,
            ttl_seconds=ttl,
        )
        cid = _correlation(x_correlation_id)
        now = utc_clock()
        session_factory = request.app.state.session_factory
        async with session_factory() as session:
            await AuditRepo(session).append_event(
                tenant_id=matched_client.tenant_id,
                event_type="workload_token_issued",
                actor_sub=matched_client.sub,
                correlation_id=cid,
                decision="allowed",
                payload={
                    "client_id": matched_client.client_id,
                    "roles": matched_client.roles,
                    "ttl_seconds": ttl,
                },
                now=now,
            )
            await session.commit()

        return JSONResponse(
            {
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": ttl,
            },
            headers={
                "Cache-Control": "no-store",
                "Pragma": "no-cache",
            },
        )

    @router.get("/ui", include_in_schema=False)
    async def control_plane_ui() -> Response:
        content, media_type = _PRELOADED_STATIC_ASSETS["/ui"]
        return Response(content=content, media_type=media_type, headers=_UI_SECURITY_HEADERS)

    @router.get("/ui/control_plane.js", include_in_schema=False)
    async def control_plane_js() -> Response:
        content, media_type = _PRELOADED_STATIC_ASSETS["/ui/control_plane.js"]
        return Response(content=content, media_type=media_type, headers=_UI_SECURITY_HEADERS)

    @router.get("/ui/control_plane.css", include_in_schema=False)
    async def control_plane_css() -> Response:
        content, media_type = _PRELOADED_STATIC_ASSETS["/ui/control_plane.css"]
        return Response(content=content, media_type=media_type, headers=_UI_SECURITY_HEADERS)

    @router.get("/metrics")
    async def prometheus_metrics(
        authorization: str | None = Header(default=None),
    ) -> Response:
        token = extract_bearer_token(authorization)
        if validated_metrics_token is not None and hmac.compare_digest(
            token, validated_metrics_token
        ):
            payload, content_type = metrics.render_prometheus()
            return Response(content=payload, media_type=content_type)

        principal = await authenticator.averify_token(token)
        _require_permission(principal, "metrics:read")
        payload, content_type = metrics.render_prometheus()
        return Response(content=payload, media_type=content_type)

    @router.post("/v1/incidents", status_code=201, response_model=IncidentDTO)
    async def create_incident(
        body: CreateIncidentRequest,
        request: Request,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> IncidentDTO:
        principal, _ = await _authenticate(request, authorization)
        _require_permission(principal, "incidents:create")
        session_factory = request.app.state.session_factory
        cid = _correlation(x_correlation_id)
        title, description, scan = _scan_incident_text(body.title, body.description)

        async with session_factory() as session:
            incident = await IncidentRepo(session).create(
                tenant_id=principal.tenant_id,
                service=body.service,
                severity=body.severity,
                title=title,
                description=description,
                created_by=principal.sub,
            )
            await AuditRepo(session).append_event(
                tenant_id=principal.tenant_id,
                event_type="incident_created",
                actor_sub=principal.sub,
                correlation_id=cid,
                decision="allowed",
                payload={
                    "incident_id": incident.id,
                    "service": body.service,
                    "severity": body.severity,
                },
                now=utc_clock(),
            )
            await record_injection_signal(
                session,
                metrics,
                scan,
                tenant_id=principal.tenant_id,
                actor_sub=principal.sub,
                correlation_id=cid,
                incident_id=incident.id,
                now=utc_clock(),
            )
            await session.commit()
            return _to_incident_dto(incident)

    async def _authenticate_connector(request: Request, authorization: str | None) -> Principal:
        principal, _ = await _authenticate(request, authorization)
        _require_permission(principal, "connectors:sync")
        return principal

    async def _read_alert_body(request: Request) -> bytes:
        """Read the body, stopping as soon as it passes the size limit."""
        raw_len = request.headers.get("content-length")
        if raw_len is not None:
            try:
                if int(raw_len) > max_request_bytes:
                    raise GuardrailError(
                        ErrorCode.PAYLOAD_TOO_LARGE,
                        f"Request body exceeds MAX_REQUEST_BYTES ({max_request_bytes})",
                        status_code=413,
                    )
            except ValueError as exc:
                raise GuardrailError(
                    ErrorCode.VALIDATION_ERROR,
                    "Invalid Content-Length header",
                    status_code=400,
                ) from exc

        raw_body = bytearray()
        async for chunk in request.stream():
            raw_body += chunk
            if len(raw_body) > max_request_bytes:
                raise GuardrailError(
                    ErrorCode.PAYLOAD_TOO_LARGE,
                    f"Request body exceeds MAX_REQUEST_BYTES ({max_request_bytes})",
                    status_code=413,
                )
        return bytes(raw_body)

    async def _accept_alert(
        request: Request,
        response: Response,
        principal: Principal,
        cid: str,
        body: CreateAlertRequest,
    ) -> AlertIntakeResponse:
        """Create the incident and queue the agent, once per alert_id."""
        cleaned_alert_id = (
            validate_bounded_identifier(body.alert_id, MAX_DEDUPE_KEY_LEN, "alert_id")
            if body.alert_id is not None
            else None
        )
        cleaned_repo = (
            validate_bounded_identifier(body.repo, 256, "repo") if body.repo is not None else None
        )
        cleaned_trace_id = (
            validate_bounded_identifier(body.trace_id, 128, "trace_id")
            if body.trace_id is not None
            else None
        )
        dedupe_key = _alert_dedupe_key(cleaned_alert_id) if cleaned_alert_id is not None else None
        title, description, scan = _scan_incident_text(body.title, body.description)

        session_factory = request.app.state.session_factory
        now = utc_clock()

        async with session_factory() as session:
            inc_repo = IncidentRepo(session)
            job_repo = AgentJobRepo(session)
            audit_repo = AuditRepo(session)

            if dedupe_key is not None:
                existing_job = await job_repo.get_by_dedupe_key(principal.tenant_id, dedupe_key)
                if existing_job is not None:
                    existing_inc = await inc_repo.get(existing_job.incident_id, principal.tenant_id)
                    if existing_inc is not None:
                        response.status_code = 200
                        return AlertIntakeResponse(
                            incident=_to_incident_dto(existing_inc),
                            job=_to_job_dto(existing_job),
                            deduplicated=True,
                        )

            try:
                async with session.begin_nested():
                    incident = await inc_repo.create(
                        tenant_id=principal.tenant_id,
                        service=body.service,
                        severity=body.severity,
                        title=title,
                        description=description,
                        created_by=principal.sub,
                    )
                    thread_id = f"triage-{incident.id}-{uuid.uuid4().hex[:8]}"
                    payload_json: dict[str, Any] = {
                        "incident_id": incident.id,
                        "tenant_id": principal.tenant_id,
                        "service": body.service,
                        "severity": body.severity,
                        "title": title,
                        "description": description,
                        "repo": cleaned_repo,
                        "pr_number": body.pr_number,
                        "trace_id": cleaned_trace_id,
                        "require_remediation_write": body.require_remediation_write,
                        "max_steps": body.max_steps,
                        "correlation_id": cid,
                    }
                    job, created = await job_repo.enqueue_triage_job(
                        tenant_id=principal.tenant_id,
                        incident_id=incident.id,
                        thread_id=thread_id,
                        payload_json=payload_json,
                        dedupe_key=dedupe_key,
                        max_attempts=job_default_max_attempts,
                        now=now,
                    )
                    if not created:
                        raise IntegrityError(
                            "duplicate alert dedupe_key",
                            params=None,
                            orig=Exception("duplicate"),
                        )
            except IntegrityError:
                await session.rollback()
                if dedupe_key is not None:
                    existing_job = await job_repo.get_by_dedupe_key(principal.tenant_id, dedupe_key)
                    if existing_job is not None:
                        existing_inc = await inc_repo.get(
                            existing_job.incident_id, principal.tenant_id
                        )
                        if existing_inc is not None:
                            response.status_code = 200
                            return AlertIntakeResponse(
                                incident=_to_incident_dto(existing_inc),
                                job=_to_job_dto(existing_job),
                                deduplicated=True,
                            )
                raise

            await audit_repo.append_event(
                tenant_id=principal.tenant_id,
                event_type="alert_received",
                actor_sub=principal.sub,
                correlation_id=cid,
                decision="allowed",
                payload={
                    "incident_id": incident.id,
                    "alert_id": cleaned_alert_id,
                    "service": body.service,
                    "severity": body.severity,
                },
                now=now,
            )
            await record_injection_signal(
                session,
                metrics,
                scan,
                tenant_id=principal.tenant_id,
                actor_sub=principal.sub,
                correlation_id=cid,
                incident_id=incident.id,
                now=now,
            )
            await audit_repo.append_event(
                tenant_id=principal.tenant_id,
                event_type="job_enqueued",
                actor_sub=principal.sub,
                correlation_id=cid,
                decision="allowed",
                payload={
                    "job_id": job.id,
                    "job_type": job.job_type,
                    "incident_id": incident.id,
                    "thread_id": job.thread_id,
                },
                now=now,
            )
            await session.commit()
            response.status_code = 201
            return AlertIntakeResponse(
                incident=_to_incident_dto(incident),
                job=_to_job_dto(job),
                deduplicated=False,
            )

    @router.post("/v1/alerts", response_model=AlertIntakeResponse)
    async def intake_alert(
        request: Request,
        response: Response,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
        x_alert_signature: str | None = Header(default=None),
    ) -> AlertIntakeResponse:
        principal, _ = await _authenticate(request, authorization)
        _require_permission(principal, "incidents:create")
        cid = _correlation(x_correlation_id)

        raw_body = await _read_alert_body(request)
        if alert_webhook_secret:
            _verify_alert_signature(raw_body, x_alert_signature, alert_webhook_secret)

        try:
            body = CreateAlertRequest.model_validate_json(raw_body)
        except ValidationError as exc:
            raise GuardrailError(
                ErrorCode.VALIDATION_ERROR,
                f"Invalid alert payload: {exc}",
                status_code=422,
            ) from exc
        # The report of such an alert is written back to that ServiceNow record.
        if (body.alert_id or "").strip().startswith(SERVICENOW_ALERT_PREFIX):
            raise GuardrailError(
                ErrorCode.VALIDATION_ERROR,
                f"alert_id must not start with '{SERVICENOW_ALERT_PREFIX}'",
                status_code=422,
            )
        return await _accept_alert(request, response, principal, cid, body)

    @router.post("/v1/alerts/servicenow", response_model=AlertIntakeResponse)
    async def intake_servicenow(
        body: CreateAlertRequest,
        request: Request,
        response: Response,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> AlertIntakeResponse:
        """Accept an incident that the agent worker read from ServiceNow."""
        principal = await _authenticate_connector(request, authorization)
        if SERVICENOW not in connectors:
            raise GuardrailError(
                ErrorCode.NOT_FOUND, "ServiceNow is not switched on", status_code=404
            )
        if not SERVICENOW_ALERT_ID_RE.fullmatch(body.alert_id or ""):
            raise GuardrailError(
                ErrorCode.VALIDATION_ERROR,
                "alert_id must be 'servicenow:' and a 32-character sys_id",
                status_code=422,
            )
        cid = _correlation(x_correlation_id)
        return await _accept_alert(request, response, principal, cid, body)

    @router.post("/v1/notifications/claim", response_model=list[NotificationDTO])
    async def claim_due_notifications(
        body: ClaimNotificationsRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> list[NotificationDTO]:
        principal = await _authenticate_connector(request, authorization)
        async with request.app.state.session_factory() as session:
            await queue_abandoned_jobs(session, connectors, principal.tenant_id, now=utc_clock())
            items = await claim_notifications(
                session,
                principal.tenant_id,
                _worker_claimed_by(principal, body.worker_id),
                limit=body.limit,
                now=utc_clock(),
            )
            await session.commit()
            return [
                NotificationDTO(
                    id=item.id, channel=item.channel, kind=item.kind, payload=item.payload_json
                )
                for item in items
            ]

    @router.post("/v1/notifications/{notification_id}/result")
    async def report_notification(
        notification_id: str,
        body: FinishNotificationRequest,
        request: Request,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> dict[str, str]:
        principal = await _authenticate_connector(request, authorization)
        now = utc_clock()
        async with request.app.state.session_factory() as session:
            item = await finish_notification(
                session,
                principal.tenant_id,
                validate_bounded_identifier(notification_id, 64, "notification_id"),
                _worker_claimed_by(principal, body.worker_id),
                error=body.error,
                now=now,
            )
            if item.status in ("sent", "failed"):
                await AuditRepo(session).append_event(
                    tenant_id=principal.tenant_id,
                    event_type=f"notification_{item.status}",
                    actor_sub=principal.sub,
                    correlation_id=_correlation(x_correlation_id),
                    decision=item.status,
                    payload={
                        "notification_id": item.id,
                        "incident_id": item.incident_id,
                        "channel": item.channel,
                        "kind": item.kind,
                        "attempts": item.attempts,
                        "error": item.last_error,
                    },
                    now=now,
                )
            await session.commit()
            return {"status": item.status}

    @router.post("/v1/alerts/pagerduty", response_model=None)
    async def intake_pagerduty(
        request: Request,
        response: Response,
        x_pagerduty_signature: str | None = Header(default=None),
    ) -> AlertIntakeResponse | dict[str, str]:
        """Accept PagerDuty V3 webhooks. The signature takes the place of a token."""
        if pagerduty is None:
            raise GuardrailError(
                ErrorCode.NOT_FOUND, "PagerDuty alerts are not configured", status_code=404
            )
        raw_body = await _read_alert_body(request)
        if not pagerduty.is_signed(raw_body, x_pagerduty_signature):
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED, "Invalid X-PagerDuty-Signature", status_code=401
            )
        try:
            event_type, fields = pagerduty.to_alert(raw_body)
            if fields is None:
                return {"status": "ignored", "event_type": event_type}
            body = CreateAlertRequest.model_validate(fields)
        except ValidationError as exc:
            raise GuardrailError(
                ErrorCode.VALIDATION_ERROR,
                f"Unexpected PagerDuty payload: {exc.error_count()} invalid field(s)",
                status_code=422,
            ) from exc
        principal = Principal(sub="pagerduty", tenant_id=pagerduty.tenant_id, role="intake")
        return await _accept_alert(request, response, principal, _correlation(None), body)

    @router.get("/v1/incidents", response_model=list[IncidentDTO])
    async def list_incidents(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        authorization: str | None = Header(default=None),
    ) -> list[IncidentDTO]:
        principal, _ = await _authenticate(request, authorization)
        _require_permission(principal, "incidents:read")
        session_factory = request.app.state.session_factory
        async with session_factory() as session:
            items = await IncidentRepo(session).list_by_tenant(principal.tenant_id, limit=limit)
            return [_to_incident_dto(item) for item in items]

    @router.get("/v1/incidents/{incident_id}", response_model=IncidentDTO)
    async def get_incident(
        incident_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> IncidentDTO:
        principal, _ = await _authenticate(request, authorization)
        _require_permission(principal, "incidents:read")
        validated_id = validate_bounded_identifier(incident_id, MAX_INCIDENT_ID_LEN, "incident_id")
        session_factory = request.app.state.session_factory
        async with session_factory() as session:
            item = await IncidentRepo(session).get(validated_id, principal.tenant_id)
            if item is None:
                raise GuardrailError(
                    ErrorCode.NOT_FOUND,
                    f"Incident '{validated_id}' not found",
                    status_code=404,
                )
            return _to_incident_dto(item)

    @router.post("/v1/incidents/{incident_id}/usage", response_model=BudgetUsageResponse)
    async def report_incident_usage(
        incident_id: str,
        body: ReportUsageRequest,
        request: Request,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> BudgetUsageResponse:
        principal, _ = await _authenticate(request, authorization)
        _require_permission(principal, "incidents:report_usage")
        validated_id = validate_bounded_identifier(incident_id, MAX_INCIDENT_ID_LEN, "incident_id")
        session_factory = request.app.state.session_factory
        cid = _correlation(x_correlation_id)
        now = utc_clock()

        async with session_factory() as session:
            incident = await IncidentRepo(session).get(validated_id, principal.tenant_id)
            if incident is None:
                raise GuardrailError(
                    ErrorCode.NOT_FOUND,
                    f"Incident '{validated_id}' not found",
                    status_code=404,
                )
            usage, agent_daily, tenant_daily = await BudgetRepo(
                session
            ).record_llm_usage_with_daily(
                tenant_id=principal.tenant_id,
                actor_sub=principal.sub,
                incident_id=validated_id,
                input_tokens=body.prompt_tokens,
                output_tokens=body.completion_tokens,
                cost_microusd=body.cost_microusd,
                now=now,
            )
            max_tool_calls = policy.defaults.max_tool_calls_per_incident
            max_cost_microusd = policy.defaults.max_cost_microusd_per_incident
            incident_cap_exceeded = usage.cost_microusd >= max_cost_microusd
            daily_agent_cap_exceeded = (
                agent_daily.cost_microusd >= policy.defaults.max_daily_cost_microusd_per_agent
            )
            daily_tenant_cap_exceeded = (
                tenant_daily.cost_microusd >= policy.defaults.max_daily_cost_microusd_per_tenant
            )
            cost_cap_exceeded = (
                incident_cap_exceeded or daily_agent_cap_exceeded or daily_tenant_cap_exceeded
            )
            if cost_cap_exceeded:
                await AuditRepo(session).append_event(
                    tenant_id=principal.tenant_id,
                    event_type="budget_exceeded",
                    actor_sub=principal.sub,
                    correlation_id=cid,
                    decision="budget_exceeded",
                    payload={
                        "incident_id": validated_id,
                        "cost_microusd": usage.cost_microusd,
                        "max_cost_microusd": max_cost_microusd,
                        "daily_agent_cost_microusd": agent_daily.cost_microusd,
                        "daily_tenant_cost_microusd": tenant_daily.cost_microusd,
                        "llm_input_tokens": usage.llm_input_tokens,
                        "llm_output_tokens": usage.llm_output_tokens,
                    },
                    now=now,
                )
            await session.commit()
            return BudgetUsageResponse(
                incident_id=validated_id,
                tenant_id=principal.tenant_id,
                tool_calls_count=usage.tool_calls_count,
                llm_input_tokens=usage.llm_input_tokens,
                llm_output_tokens=usage.llm_output_tokens,
                cost_microusd=usage.cost_microusd,
                max_tool_calls=max_tool_calls,
                max_cost_microusd=max_cost_microusd,
                cost_cap_exceeded=cost_cap_exceeded,
                daily_agent_cost_cap_exceeded=daily_agent_cap_exceeded,
                daily_tenant_cost_cap_exceeded=daily_tenant_cap_exceeded,
            )

    @router.get("/v1/approvals", response_model=list[ApprovalDTO])
    async def list_approvals(
        request: Request,
        status: Annotated[ApprovalStatus | None, Query()] = None,
        limit: int = Query(default=50, ge=1, le=200),
        authorization: str | None = Header(default=None),
    ) -> list[ApprovalDTO]:
        principal, _ = await _authenticate(request, authorization)
        _require_permission(principal, "approvals:read")
        session_factory = request.app.state.session_factory
        status_str = status.value if status is not None else None
        async with session_factory() as session:
            items = await ApprovalRepo(session).list_approvals(
                principal.tenant_id, status=status_str, limit=limit
            )
            return await _to_approval_dtos(session, items)

    @router.get("/v1/approvals/{approval_id}", response_model=ApprovalDTO)
    async def get_approval(
        approval_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> ApprovalDTO:
        principal, _ = await _authenticate(request, authorization)
        _require_permission(principal, "approvals:read")
        validated_id = validate_bounded_identifier(approval_id, MAX_APPROVAL_ID_LEN, "approval_id")
        session_factory = request.app.state.session_factory
        async with session_factory() as session:
            item = await ApprovalRepo(session).get_approval(validated_id, principal.tenant_id)
            if item is None:
                raise GuardrailError(
                    ErrorCode.APPROVAL_NOT_FOUND,
                    f"Approval '{validated_id}' not found",
                    status_code=404,
                )
            return (await _to_approval_dtos(session, [item]))[0]

    @router.get("/v1/approvals/{approval_id}/findings", response_model=ApprovalFindingsDTO)
    async def get_approval_findings(
        approval_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> ApprovalFindingsDTO:
        principal, _ = await _authenticate(request, authorization)
        _require_permission(principal, "approvals:read")
        _require_permission(principal, "incidents:read")
        validated_id = validate_bounded_identifier(approval_id, MAX_APPROVAL_ID_LEN, "approval_id")
        session_factory = request.app.state.session_factory
        async with session_factory() as session:
            item = await ApprovalRepo(session).get_approval(validated_id, principal.tenant_id)
            if item is None:
                raise GuardrailError(
                    ErrorCode.APPROVAL_NOT_FOUND,
                    f"Approval '{validated_id}' not found",
                    status_code=404,
                )
            return await load_findings(session, item)

    @router.post("/v1/approvals/{approval_id}/approve", response_model=ApprovalDTO)
    async def approve_request(
        approval_id: str,
        request: Request,
        body: Annotated[ApprovalDecisionRequest | None, Body()] = None,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> ApprovalDTO:
        principal, _ = await _authenticate(request, authorization)
        if not policy.can_approve(principal):
            raise GuardrailError(
                ErrorCode.FORBIDDEN,
                "Caller lacks control-plane permission 'approvals:approve'",
                status_code=403,
            )
        validated_id = validate_bounded_identifier(approval_id, MAX_APPROVAL_ID_LEN, "approval_id")
        session_factory = request.app.state.session_factory
        cid = _correlation(x_correlation_id)
        reason = body.reason if body is not None else None
        now = utc_clock()

        async with session_factory() as session:
            approval = await ApprovalRepo(session).approve(
                approval_id=validated_id,
                tenant_id=principal.tenant_id,
                approver_sub=principal.sub,
                reason=reason,
                now=now,
            )
            metrics.hitl_approvals_total.labels(
                status="approved",
                risk_level=approval.risk_level,
            ).inc()
            await AuditRepo(session).append_event(
                tenant_id=principal.tenant_id,
                event_type="approval_approved",
                actor_sub=principal.sub,
                correlation_id=cid,
                tool_name=approval.tool_name,
                args_hash=approval.args_hash,
                decision="approved",
                payload={"approval_id": approval.id, "reason": reason},
                now=now,
            )
            await _maybe_enqueue_resume_job(
                session,
                principal=principal,
                approval=approval,
                decision="approved",
                reason=reason,
                correlation_id=cid,
                max_attempts=job_default_max_attempts,
                now=now,
            )
            await session.commit()
            return (await _to_approval_dtos(session, [approval]))[0]

    @router.post("/v1/approvals/{approval_id}/reject", response_model=ApprovalDTO)
    async def reject_request(
        approval_id: str,
        request: Request,
        body: Annotated[ApprovalDecisionRequest | None, Body()] = None,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> ApprovalDTO:
        principal, _ = await _authenticate(request, authorization)
        if not policy.can_reject(principal):
            raise GuardrailError(
                ErrorCode.FORBIDDEN,
                "Caller lacks control-plane permission 'approvals:reject'",
                status_code=403,
            )
        validated_id = validate_bounded_identifier(approval_id, MAX_APPROVAL_ID_LEN, "approval_id")
        session_factory = request.app.state.session_factory
        cid = _correlation(x_correlation_id)
        reason = body.reason if body is not None else None
        now = utc_clock()

        async with session_factory() as session:
            approval = await ApprovalRepo(session).reject(
                approval_id=validated_id,
                tenant_id=principal.tenant_id,
                approver_sub=principal.sub,
                reason=reason,
                now=now,
            )
            metrics.hitl_approvals_total.labels(
                status="rejected",
                risk_level=approval.risk_level,
            ).inc()
            await AuditRepo(session).append_event(
                tenant_id=principal.tenant_id,
                event_type="approval_rejected",
                actor_sub=principal.sub,
                correlation_id=cid,
                tool_name=approval.tool_name,
                args_hash=approval.args_hash,
                decision="rejected",
                payload={"approval_id": approval.id, "reason": reason},
                now=now,
            )
            await _maybe_enqueue_resume_job(
                session,
                principal=principal,
                approval=approval,
                decision="rejected",
                reason=reason,
                correlation_id=cid,
                max_attempts=job_default_max_attempts,
                now=now,
            )
            await session.commit()
            return (await _to_approval_dtos(session, [approval]))[0]

    @router.post("/v1/jobs/claim", response_model=AgentJobDTO)
    async def claim_next_job(
        body: ClaimJobRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> AgentJobDTO | Response:
        principal, _ = await _authenticate(request, authorization)
        _require_permission(principal, "jobs:claim")
        claimed_by = _worker_claimed_by(principal, body.worker_id)
        lease = body.lease_seconds if body.lease_seconds is not None else job_default_lease_seconds
        session_factory = request.app.state.session_factory
        now = utc_clock()

        async with session_factory() as session:
            # Nobody decided in time: let the agent finish its report without the change.
            for approval in await AgentJobRepo(session).list_undecided_expired_approvals(
                principal.tenant_id, now=now
            ):
                await _maybe_enqueue_resume_job(
                    session,
                    principal=principal,
                    approval=approval,
                    decision="rejected",
                    reason="Nobody decided before the request expired.",
                    correlation_id=_correlation(None),
                    max_attempts=job_default_max_attempts,
                    now=now,
                )
            job = await AgentJobRepo(session).claim_next_job(
                principal.tenant_id,
                claimed_by,
                lease_seconds=lease,
                now=now,
            )
            await session.commit()
            if job is None:
                return Response(status_code=204)
            return JSONResponse(
                content=_to_job_dto(job).model_dump(mode="json"),
                status_code=200,
            )

    @router.post("/v1/jobs/{job_id}/heartbeat", response_model=AgentJobDTO)
    async def heartbeat_job(
        job_id: str,
        body: HeartbeatJobRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> AgentJobDTO:
        principal, _ = await _authenticate(request, authorization)
        _require_permission(principal, "jobs:update")
        validated_job_id = validate_bounded_identifier(job_id, 64, "job_id")
        claimed_by = _worker_claimed_by(principal, body.worker_id)
        lease = body.lease_seconds if body.lease_seconds is not None else job_default_lease_seconds
        session_factory = request.app.state.session_factory

        async with session_factory() as session:
            job = await AgentJobRepo(session).heartbeat(
                validated_job_id,
                principal.tenant_id,
                claimed_by,
                lease_seconds=lease,
                now=utc_clock(),
            )
            await session.commit()
            return _to_job_dto(job)

    @router.post("/v1/jobs/{job_id}/complete", response_model=AgentJobDTO)
    async def complete_job(
        job_id: str,
        body: CompleteJobRequest,
        request: Request,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> AgentJobDTO:
        principal, _ = await _authenticate(request, authorization)
        _require_permission(principal, "jobs:update")
        validated_job_id = validate_bounded_identifier(job_id, 64, "job_id")
        cleaned_thread_id = validate_bounded_identifier(
            body.thread_id, MAX_THREAD_ID_LEN, "thread_id"
        )
        claimed_by = _worker_claimed_by(principal, body.worker_id)
        cid = _correlation(x_correlation_id)
        now = utc_clock()

        redacted_result: dict[str, Any] | None = None
        if body.result_json is not None:
            redacted_val, _ = redact_value(body.result_json)
            redacted_result = (
                dict(redacted_val) if isinstance(redacted_val, dict) else {"result": redacted_val}
            )

        session_factory = request.app.state.session_factory
        async with session_factory() as session:
            job_repo = AgentJobRepo(session)
            if body.outcome == "awaiting_approval":
                if not body.pending_approval_id:
                    raise GuardrailError(
                        ErrorCode.VALIDATION_ERROR,
                        "pending_approval_id is required when outcome='awaiting_approval'",
                        status_code=400,
                    )
                cleaned_apr_id = validate_bounded_identifier(
                    body.pending_approval_id, MAX_APPROVAL_ID_LEN, "pending_approval_id"
                )
                approval = await ApprovalRepo(session).get_approval(
                    cleaned_apr_id, principal.tenant_id, populate_existing=True
                )
                if approval is None:
                    raise GuardrailError(
                        ErrorCode.APPROVAL_NOT_FOUND,
                        f"Approval '{cleaned_apr_id}' not found",
                        status_code=404,
                    )
                existing_job = await job_repo.get(
                    validated_job_id, principal.tenant_id, populate_existing=True
                )
                if existing_job is None:
                    raise GuardrailError(
                        ErrorCode.NOT_FOUND,
                        f"Job '{validated_job_id}' not found",
                        status_code=404,
                    )
                if (
                    approval.incident_id is not None
                    and approval.incident_id != existing_job.incident_id
                ):
                    raise GuardrailError(
                        ErrorCode.VALIDATION_ERROR,
                        "Approval incident_id does not match job incident_id",
                        status_code=400,
                    )

                if approval.status in (
                    ApprovalStatus.APPROVED.value,
                    ApprovalStatus.REJECTED.value,
                ):
                    job = await job_repo.complete(
                        validated_job_id,
                        principal.tenant_id,
                        claimed_by,
                        result_json=redacted_result,
                        now=now,
                    )
                    resume_job, resume_created = await job_repo.enqueue_resume_job(
                        tenant_id=principal.tenant_id,
                        incident_id=job.incident_id,
                        thread_id=cleaned_thread_id,
                        approval_id=approval.id,
                        approval_decision=approval.status,
                        payload_json={
                            "approval_id": approval.id,
                            "decision": approval.status,
                            "reason": approval.reason or "",
                            "approved_by": approval.approved_by or "",
                            "correlation_id": cid,
                        },
                        max_attempts=job_default_max_attempts,
                        now=now,
                    )
                    if resume_created:
                        await AuditRepo(session).append_event(
                            tenant_id=principal.tenant_id,
                            event_type="job_enqueued",
                            actor_sub=principal.sub,
                            correlation_id=cid,
                            decision="allowed",
                            payload={
                                "job_id": resume_job.id,
                                "job_type": resume_job.job_type,
                                "incident_id": resume_job.incident_id,
                                "thread_id": resume_job.thread_id,
                                "approval_id": approval.id,
                                "approval_decision": approval.status,
                                "race_resolved_from_job_id": job.id,
                            },
                            now=now,
                        )
                else:
                    job = await job_repo.mark_awaiting_approval(
                        validated_job_id,
                        principal.tenant_id,
                        claimed_by,
                        thread_id=cleaned_thread_id,
                        pending_approval_id=cleaned_apr_id,
                        result_json=redacted_result,
                        now=now,
                    )
                await session.commit()
                return _to_job_dto(job)

            job = await job_repo.complete(
                validated_job_id,
                principal.tenant_id,
                claimed_by,
                result_json=redacted_result,
                now=now,
            )
            inc_status = "triaged" if body.outcome == "completed" else "needs_review"
            triage_report = _extract_triage_report(redacted_result)
            await IncidentRepo(session).update_status(
                job.incident_id,
                principal.tenant_id,
                status=inc_status,
                triage_report=triage_report,
            )
            await queue_outcome(
                session,
                connectors,
                job,
                kind="report" if inc_status == "triaged" else "needs_person",
                now=now,
            )
            await session.commit()
            return _to_job_dto(job)

    @router.post("/v1/jobs/{job_id}/fail", response_model=AgentJobDTO)
    async def fail_job(
        job_id: str,
        body: FailJobRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> AgentJobDTO:
        principal, _ = await _authenticate(request, authorization)
        _require_permission(principal, "jobs:update")
        validated_job_id = validate_bounded_identifier(job_id, 64, "job_id")
        claimed_by = _worker_claimed_by(principal, body.worker_id)
        session_factory = request.app.state.session_factory

        async with session_factory() as session:
            job = await AgentJobRepo(session).fail(
                validated_job_id,
                principal.tenant_id,
                claimed_by,
                error_message=body.error_message,
                base_backoff_seconds=job_retry_base_backoff_seconds,
                now=utc_clock(),
            )
            if job.status == AgentJobStatus.DEAD_LETTER.value:
                await IncidentRepo(session).update_status(
                    job.incident_id,
                    principal.tenant_id,
                    status="needs_review",
                )
            await session.commit()
            return _to_job_dto(job)

    @router.get("/v1/jobs", response_model=list[AgentJobDTO])
    async def list_jobs(
        request: Request,
        status: Annotated[AgentJobStatus | None, Query()] = None,
        incident_id: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        authorization: str | None = Header(default=None),
    ) -> list[AgentJobDTO]:
        principal, _ = await _authenticate(request, authorization)
        _require_permission(principal, "jobs:read")
        cleaned_inc_id = (
            validate_bounded_identifier(incident_id, MAX_INCIDENT_ID_LEN, "incident_id")
            if incident_id is not None
            else None
        )
        status_str = status.value if status is not None else None
        session_factory = request.app.state.session_factory
        async with session_factory() as session:
            items = await AgentJobRepo(session).list_jobs(
                principal.tenant_id,
                status=status_str,
                incident_id=cleaned_inc_id,
                limit=limit,
            )
            return [_to_job_dto(item) for item in items]

    @router.get("/v1/jobs/{job_id}", response_model=AgentJobDTO)
    async def get_job(
        job_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> AgentJobDTO:
        principal, _ = await _authenticate(request, authorization)
        _require_permission(principal, "jobs:read")
        validated_id = validate_bounded_identifier(job_id, 64, "job_id")
        session_factory = request.app.state.session_factory
        async with session_factory() as session:
            item = await AgentJobRepo(session).get(validated_id, principal.tenant_id)
            if item is None:
                raise GuardrailError(
                    ErrorCode.NOT_FOUND,
                    f"Job '{validated_id}' not found",
                    status_code=404,
                )
            return _to_job_dto(item)

    @router.get("/v1/audit/events", response_model=list[ToolCallAuditRecord])
    async def list_audit_events(
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
        authorization: str | None = Header(default=None),
    ) -> list[ToolCallAuditRecord]:
        principal, _ = await _authenticate(request, authorization)
        if not policy.can_read_audit(principal):
            raise GuardrailError(
                ErrorCode.FORBIDDEN,
                "Caller lacks control-plane permission 'audit:read'",
                status_code=403,
            )
        session_factory = request.app.state.session_factory
        async with session_factory() as session:
            events = await AuditRepo(session).list_events(principal.tenant_id, limit=limit)
            return [_to_audit_dto(ev) for ev in events]

    @router.post("/v1/audit/verify", response_model=AuditVerifyResponse)
    async def verify_audit_chain(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> AuditVerifyResponse:
        principal, _ = await _authenticate(request, authorization)
        if not policy.can_verify_audit(principal):
            raise GuardrailError(
                ErrorCode.FORBIDDEN,
                "Caller lacks control-plane permission 'audit:verify'",
                status_code=403,
            )
        session_factory = request.app.state.session_factory
        async with session_factory() as session:
            valid, checked_count, broken_seq = await AuditRepo(session).verify_chain(
                principal.tenant_id
            )
            return AuditVerifyResponse(
                valid=valid,
                checked_count=checked_count,
                broken_seq=broken_seq,
                tenant_id=principal.tenant_id,
            )

    @router.post("/v1/audit/anchor", response_model=AuditAnchorTriggerResponse)
    async def trigger_audit_anchor(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> AuditAnchorTriggerResponse:
        principal, _ = await _authenticate(request, authorization)
        if not policy.can_verify_audit(principal):
            raise GuardrailError(
                ErrorCode.FORBIDDEN,
                "Caller lacks control-plane permission 'audit:verify'",
                status_code=403,
            )
        anchor_service = getattr(request.app.state, "audit_anchor_service", None)
        if anchor_service is None:
            raise GuardrailError(
                ErrorCode.VALIDATION_ERROR,
                "Audit WORM anchor backend is not configured",
                status_code=400,
            )
        anchor = await anchor_service.anchor_tenant(principal.tenant_id)
        return AuditAnchorTriggerResponse(
            anchored=anchor is not None,
            tenant_id=principal.tenant_id,
            anchor=_to_anchor_dto(anchor) if anchor is not None else None,
        )

    @router.get("/v1/audit/anchors", response_model=list[AuditAnchorDTO])
    async def list_audit_anchors(
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
        authorization: str | None = Header(default=None),
    ) -> list[AuditAnchorDTO]:
        principal, _ = await _authenticate(request, authorization)
        if not policy.can_verify_audit(principal):
            raise GuardrailError(
                ErrorCode.FORBIDDEN,
                "Caller lacks control-plane permission 'audit:verify'",
                status_code=403,
            )
        session_factory = request.app.state.session_factory
        async with session_factory() as session:
            anchors = await AuditAnchorRepo(session).list_anchors(principal.tenant_id, limit=limit)
            return [_to_anchor_dto(item) for item in anchors]

    return router
