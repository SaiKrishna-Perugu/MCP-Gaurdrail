"""Control Plane REST API routes for incidents, HITL approvals, audit chain, and metrics."""

import hmac
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Body, Header, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from apps.gateway.auth import JWTAuthenticator, extract_bearer_token
from apps.gateway.metrics import GatewayMetrics
from apps.gateway.policy import PolicyEngine
from apps.shared.config import validate_metrics_token
from apps.shared.contracts import (
    MAX_APPROVAL_ID_LEN,
    MAX_CORRELATION_ID_LEN,
    MAX_DESCRIPTION_LEN,
    MAX_INCIDENT_ID_LEN,
    MAX_REASON_LEN,
    MAX_SERVICE_LEN,
    MAX_TITLE_LEN,
    ApprovalDTO,
    ApprovalStatus,
    ErrorCode,
    GuardrailError,
    IncidentDTO,
    Principal,
    ToolCallAuditRecord,
    validate_bounded_identifier,
)
from apps.shared.db.models import Approval, AuditEvent, Incident
from apps.shared.db.repositories import ApprovalRepo, AuditRepo, BudgetRepo, IncidentRepo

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


def build_control_router(
    *,
    authenticator: JWTAuthenticator,
    policy: PolicyEngine,
    metrics: GatewayMetrics,
    metrics_auth_token: str | None = None,
    utc_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> APIRouter:
    """Build the FastAPI APIRouter for Control Plane, health, and Prometheus metrics."""
    router = APIRouter()
    validated_metrics_token = validate_metrics_token(metrics_auth_token)

    async def _authenticate(authorization: str | None) -> Principal:
        token = extract_bearer_token(authorization)
        return await authenticator.averify_token(token)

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

    @router.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "mcp-guardrail-gateway"}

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
        principal = await _authenticate(authorization)
        _require_permission(principal, "incidents:create")
        session_factory = request.app.state.session_factory
        cid = _correlation(x_correlation_id)

        async with session_factory() as session:
            incident = await IncidentRepo(session).create(
                tenant_id=principal.tenant_id,
                service=body.service,
                severity=body.severity,
                title=body.title,
                description=body.description,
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
            await session.commit()
            return _to_incident_dto(incident)

    @router.get("/v1/incidents", response_model=list[IncidentDTO])
    async def list_incidents(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        authorization: str | None = Header(default=None),
    ) -> list[IncidentDTO]:
        principal = await _authenticate(authorization)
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
        principal = await _authenticate(authorization)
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
        principal = await _authenticate(authorization)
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
        principal = await _authenticate(authorization)
        _require_permission(principal, "approvals:read")
        session_factory = request.app.state.session_factory
        status_str = status.value if status is not None else None
        async with session_factory() as session:
            items = await ApprovalRepo(session).list_approvals(
                principal.tenant_id, status=status_str, limit=limit
            )
            return [_to_approval_dto(item) for item in items]

    @router.get("/v1/approvals/{approval_id}", response_model=ApprovalDTO)
    async def get_approval(
        approval_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> ApprovalDTO:
        principal = await _authenticate(authorization)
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
            return _to_approval_dto(item)

    @router.post("/v1/approvals/{approval_id}/approve", response_model=ApprovalDTO)
    async def approve_request(
        approval_id: str,
        request: Request,
        body: Annotated[ApprovalDecisionRequest | None, Body()] = None,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> ApprovalDTO:
        principal = await _authenticate(authorization)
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
            await session.commit()
            return _to_approval_dto(approval)

    @router.post("/v1/approvals/{approval_id}/reject", response_model=ApprovalDTO)
    async def reject_request(
        approval_id: str,
        request: Request,
        body: Annotated[ApprovalDecisionRequest | None, Body()] = None,
        authorization: str | None = Header(default=None),
        x_correlation_id: str | None = Header(default=None),
    ) -> ApprovalDTO:
        principal = await _authenticate(authorization)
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
            await session.commit()
            return _to_approval_dto(approval)

    @router.get("/v1/audit/events", response_model=list[ToolCallAuditRecord])
    async def list_audit_events(
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
        authorization: str | None = Header(default=None),
    ) -> list[ToolCallAuditRecord]:
        principal = await _authenticate(authorization)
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
        principal = await _authenticate(authorization)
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

    return router
