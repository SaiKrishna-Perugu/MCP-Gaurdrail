"""North-facing MCP low-level Server implementing the 9-step deterministic guardrail pipeline."""

import json
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import jsonschema
import sqlalchemy as sa
from mcp import types
from mcp.server.lowlevel import Server
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from apps.gateway.auth import RequestContext, request_context_var
from apps.gateway.downstream.client import DownstreamClientManager
from apps.gateway.downstream.registry import DownstreamToolEntry
from apps.gateway.metrics import GatewayMetrics
from apps.gateway.policy import PolicyEngine
from apps.gateway.rate_limit import AsyncRateLimiter
from apps.shared.canonical import CanonicalizationError, compute_args_fingerprint
from apps.shared.contracts import ErrorCode, GuardrailError
from apps.shared.db.models import Approval, IdempotencyLedger
from apps.shared.db.repositories import (
    ApprovalError,
    ApprovalRepo,
    AuditRepo,
    BudgetRepo,
    IdempotencyRepo,
    IncidentRepo,
)
from apps.shared.injection import sanitize_and_wrap_untrusted
from apps.shared.redaction import RedactionSummary, redact_value
from apps.shared.telemetry import get_logger, trace_mcp_tool_call

logger = get_logger(__name__)


def _is_untrusted_read_tool(tool_name: str) -> bool:
    return (
        tool_name.startswith("logs__")
        or tool_name.startswith("github__get_")
        or tool_name.startswith("github__list_")
        or tool_name.startswith("runbooks__")
    )


def _strip_tenant_id_from_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of JSON Schema with caller-controllable 'tenant_id' removed."""
    copied = dict(schema)
    raw_props = copied.get("properties")
    if isinstance(raw_props, dict) and "tenant_id" in raw_props:
        new_props = dict(raw_props)
        new_props.pop("tenant_id", None)
        copied["properties"] = new_props
    raw_required = copied.get("required")
    if isinstance(raw_required, list) and "tenant_id" in raw_required:
        copied["required"] = [item for item in raw_required if item != "tenant_id"]
    return copied


def _tool_accepts_tenant_id(tool_entry: DownstreamToolEntry) -> bool:
    """Return True if downstream tool input schema declares a 'tenant_id' property."""
    props = tool_entry.input_schema.get("properties")
    return isinstance(props, dict) and "tenant_id" in props


def _meta_str(meta: types.RequestParams.Meta | None, key: str) -> str | None:
    if meta is None:
        return None
    extra = meta.model_extra or {}
    val = extra.get(key)
    if isinstance(val, str) and val.strip():
        return val.strip()
    return None


def _error_result(
    code: ErrorCode,
    message: str,
    details: dict[str, Any] | None = None,
) -> types.ServerResult:
    payload: dict[str, Any] = {
        "code": code.value,
        "message": message,
        "details": details or {},
    }
    return types.ServerResult(
        types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(payload))],
            structuredContent=payload,
            isError=True,
        )
    )


def _record_redaction_metrics(
    metrics: GatewayMetrics,
    summary: RedactionSummary,
    direction: str,
) -> None:
    if summary.redacted_count <= 0:
        return
    if len(summary.categories) == 1:
        metrics.redactions_total.labels(
            category=summary.categories[0],
            direction=direction,
        ).inc(summary.redacted_count)
    else:
        for category in summary.categories:
            metrics.redactions_total.labels(
                category=category,
                direction=direction,
            ).inc()


async def _peek_idempotency(
    session: AsyncSession,
    tenant_id: str,
    idempotency_key: str,
    now: datetime,
) -> IdempotencyLedger | None:
    stmt = sa.select(IdempotencyLedger).where(
        IdempotencyLedger.tenant_id == tenant_id,
        IdempotencyLedger.idempotency_key == idempotency_key,
    )
    entry = (await session.execute(stmt)).scalar_one_or_none()
    if entry is not None and entry.expires_at <= now:
        return None
    return entry


def create_mcp_server(
    *,
    downstream: DownstreamClientManager,
    policy: PolicyEngine,
    session_factory: async_sessionmaker[AsyncSession],
    rate_limiter: AsyncRateLimiter,
    metrics: GatewayMetrics,
    idempotency_lease_seconds: int | None = None,
    utc_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    monotonic_clock: Callable[[], float] = time.monotonic,
) -> Server[Any, Any]:
    """Create the low-level MCP Server enforcing deterministic guardrails on all tool calls."""
    server: Server[Any, Any] = Server("mcp-guardrail-gateway")
    effective_lease_seconds = (
        idempotency_lease_seconds
        if idempotency_lease_seconds is not None
        else policy.defaults.idempotency_in_progress_lease_seconds
    )

    async def handle_list_tools(_req: types.ListToolsRequest) -> types.ServerResult:
        ctx: RequestContext | None = request_context_var.get()
        if ctx is None:
            raise GuardrailError(
                ErrorCode.UNAUTHORIZED,
                "Missing authenticated RequestContext",
                status_code=401,
            )
        visible = [
            tool.model_copy(update={"inputSchema": _strip_tenant_id_from_schema(tool.inputSchema)})
            for tool in downstream.list_all_tools()
            if policy.is_tool_visible(ctx.principal, tool.name)
        ]
        return types.ServerResult(types.ListToolsResult(tools=visible))

    async def handle_call_tool(req: types.CallToolRequest) -> types.ServerResult:
        ctx: RequestContext | None = request_context_var.get()
        if ctx is None:
            return _error_result(ErrorCode.UNAUTHORIZED, "Missing authenticated RequestContext")

        principal = ctx.principal
        correlation_id = ctx.correlation_id
        tool_name = req.params.name
        arguments: dict[str, Any] = dict(req.params.arguments or {})
        caller_tenant_id = arguments.pop("tenant_id", None)
        tenant_id_overridden = (
            caller_tenant_id is not None and caller_tenant_id != principal.tenant_id
        )

        approval_id = ctx.approval_id or _meta_str(req.params.meta, "approval_id")
        idempotency_key = ctx.idempotency_key or _meta_str(req.params.meta, "idempotency_key")
        incident_id = ctx.incident_id or _meta_str(req.params.meta, "incident_id")

        raw_redacted, outbound_summary = redact_value(arguments)
        args_redacted: dict[str, Any] = (
            raw_redacted if isinstance(raw_redacted, dict) else {"value": raw_redacted}
        )

        # Step 1: Sliding-window rate limit check
        try:
            await rate_limiter.check_or_raise(principal.tenant_id, principal.sub)
        except GuardrailError as exc:
            metrics.tool_calls_total.labels(
                tool_name=tool_name,
                decision="rate_limited",
                tenant_id=principal.tenant_id,
            ).inc()
            async with session_factory() as session:
                await AuditRepo(session).append_event(
                    tenant_id=principal.tenant_id,
                    event_type="tool_call",
                    actor_sub=principal.sub,
                    correlation_id=correlation_id,
                    tool_name=tool_name,
                    decision="rate_limited",
                    payload={"reason": exc.message, "details": exc.details},
                    now=utc_clock(),
                )
                await session.commit()
            return _error_result(exc.code, exc.message, exc.details)

        # Step 2: Default-deny RBAC & ABAC argument constraint evaluation
        decision = policy.evaluate_tool_call(principal, tool_name, arguments)
        if not decision.allowed:
            metrics.tool_calls_total.labels(
                tool_name=tool_name,
                decision="denied",
                tenant_id=principal.tenant_id,
            ).inc()
            async with session_factory() as session:
                await AuditRepo(session).append_event(
                    tenant_id=principal.tenant_id,
                    event_type="tool_call",
                    actor_sub=principal.sub,
                    correlation_id=correlation_id,
                    tool_name=tool_name,
                    decision="denied",
                    policy_rule_id=decision.rule_id,
                    payload={"reason": decision.reason, "args_redacted": args_redacted},
                    now=utc_clock(),
                )
                await session.commit()
            return _error_result(
                ErrorCode.POLICY_DENIED,
                decision.reason,
                {"rule_id": decision.rule_id, "tool_name": tool_name},
            )

        # Step 2.5: Require incident_id when caller's role mandates incident-scoped tracking
        if policy.requires_incident_id(principal) and not incident_id:
            metrics.tool_calls_total.labels(
                tool_name=tool_name,
                decision="incident_id_required",
                tenant_id=principal.tenant_id,
            ).inc()
            async with session_factory() as session:
                await AuditRepo(session).append_event(
                    tenant_id=principal.tenant_id,
                    event_type="tool_call",
                    actor_sub=principal.sub,
                    correlation_id=correlation_id,
                    tool_name=tool_name,
                    decision="denied",
                    policy_rule_id=decision.rule_id,
                    payload={"reason": "incident_id is required for this role"},
                    now=utc_clock(),
                )
                await session.commit()
            return _error_result(
                ErrorCode.VALIDATION_ERROR,
                (
                    f"Role requires X-Incident-Id header or _meta.incident_id "
                    f"before calling '{tool_name}'"
                ),
                {"tool_name": tool_name, "reason": "incident_id_required"},
            )

        # Step 3: Downstream tool resolution & JSON Schema validation
        tool_entry = downstream.get_tool(tool_name)
        if tool_entry is None:
            return _error_result(
                ErrorCode.NOT_FOUND,
                f"Tool '{tool_name}' is not registered on any downstream server",
                {"tool_name": tool_name},
            )

        if _tool_accepts_tenant_id(tool_entry):
            arguments["tenant_id"] = principal.tenant_id

        try:
            jsonschema.validate(instance=arguments, schema=tool_entry.input_schema)
        except jsonschema.ValidationError as exc:
            metrics.tool_calls_total.labels(
                tool_name=tool_name,
                decision="validation_error",
                tenant_id=principal.tenant_id,
            ).inc()
            async with session_factory() as session:
                await AuditRepo(session).append_event(
                    tenant_id=principal.tenant_id,
                    event_type="tool_call",
                    actor_sub=principal.sub,
                    correlation_id=correlation_id,
                    tool_name=tool_name,
                    decision="validation_error",
                    policy_rule_id=decision.rule_id,
                    payload={"reason": exc.message, "args_redacted": args_redacted},
                    now=utc_clock(),
                )
                await session.commit()
            return _error_result(
                ErrorCode.VALIDATION_ERROR,
                f"Input schema validation failed: {exc.message}",
                {"tool_name": tool_name},
            )

        # Step 4: RFC-8785 canonical SHA-256 argument fingerprinting
        try:
            args_hash = compute_args_fingerprint(
                tenant_id=principal.tenant_id,
                tool_name=tool_name,
                tool_schema_hash=tool_entry.schema_hash,
                arguments=arguments,
            )
        except CanonicalizationError as exc:
            return _error_result(
                ErrorCode.VALIDATION_ERROR,
                f"Argument canonicalization failed: {exc}",
                {"tool_name": tool_name},
            )

        # Step 5: Idempotency key requirement & non-mutating replay/conflict check
        if decision.require_idempotency_key and not idempotency_key:
            metrics.tool_calls_total.labels(
                tool_name=tool_name,
                decision="idempotency_key_required",
                tenant_id=principal.tenant_id,
            ).inc()
            async with session_factory() as session:
                await AuditRepo(session).append_event(
                    tenant_id=principal.tenant_id,
                    event_type="tool_call",
                    actor_sub=principal.sub,
                    correlation_id=correlation_id,
                    tool_name=tool_name,
                    args_hash=args_hash,
                    decision="denied",
                    policy_rule_id=decision.rule_id,
                    payload={"reason": "Idempotency-Key is required for write tools"},
                    now=utc_clock(),
                )
                await session.commit()
            return _error_result(
                ErrorCode.IDEMPOTENCY_KEY_REQUIRED,
                f"Tool '{tool_name}' requires an Idempotency-Key header or _meta.idempotency_key",
                {"tool_name": tool_name},
            )

        async with session_factory() as session:
            audit_repo = AuditRepo(session)
            approval_repo = ApprovalRepo(session)
            idem_repo = IdempotencyRepo(session)
            budget_repo = BudgetRepo(session)
            incident_repo = IncidentRepo(session)
            now = utc_clock()

            if idempotency_key is not None:
                existing_idem = await _peek_idempotency(
                    session, principal.tenant_id, idempotency_key, now
                )
                if existing_idem is not None:
                    if existing_idem.tool_name != tool_name or existing_idem.args_hash != args_hash:
                        metrics.tool_calls_total.labels(
                            tool_name=tool_name,
                            decision="idempotency_conflict",
                            tenant_id=principal.tenant_id,
                        ).inc()
                        await audit_repo.append_event(
                            tenant_id=principal.tenant_id,
                            event_type="tool_call",
                            actor_sub=principal.sub,
                            correlation_id=correlation_id,
                            tool_name=tool_name,
                            args_hash=args_hash,
                            decision="idempotency_conflict",
                            policy_rule_id=decision.rule_id,
                            payload={
                                "idempotency_key": idempotency_key,
                                "existing_tool_name": existing_idem.tool_name,
                            },
                            now=now,
                        )
                        await session.commit()
                        return _error_result(
                            ErrorCode.IDEMPOTENCY_CONFLICT,
                            "Idempotency-Key already bound to different tool or arguments",
                            {"idempotency_key": idempotency_key},
                        )

                    if existing_idem.status == "in_progress" and (
                        existing_idem.lease_expires_at is None
                        or existing_idem.lease_expires_at > now
                    ):
                        return _error_result(
                            ErrorCode.IDEMPOTENCY_IN_PROGRESS,
                            "Request with this Idempotency-Key is currently in progress",
                            {"idempotency_key": idempotency_key},
                        )

                    if (
                        existing_idem.status == "completed"
                        and existing_idem.response_payload is not None
                    ):
                        can_replay = True
                        if decision.requires_hitl:
                            if approval_id is None:
                                can_replay = False
                            else:
                                existing_approval: (
                                    Approval | None
                                ) = await approval_repo.get_approval(
                                    approval_id, principal.tenant_id
                                )
                                can_replay = (
                                    existing_approval is not None
                                    and existing_approval.requested_by == principal.sub
                                    and existing_approval.tool_name == tool_name
                                    and existing_approval.args_hash == args_hash
                                )
                        if can_replay:
                            metrics.tool_calls_total.labels(
                                tool_name=tool_name,
                                decision="idempotent_replay",
                                tenant_id=principal.tenant_id,
                            ).inc()
                            await audit_repo.append_event(
                                tenant_id=principal.tenant_id,
                                event_type="tool_call",
                                actor_sub=principal.sub,
                                correlation_id=correlation_id,
                                tool_name=tool_name,
                                args_hash=args_hash,
                                decision="idempotent_replay",
                                policy_rule_id=decision.rule_id,
                                payload={"idempotency_key": idempotency_key},
                                now=now,
                            )
                            await session.commit()
                            cached = dict(existing_idem.response_payload)
                            return types.ServerResult(
                                types.CallToolResult(
                                    content=[
                                        types.TextContent(type="text", text=json.dumps(cached))
                                    ],
                                    structuredContent=cached,
                                    isError=False,
                                )
                            )

            # Step 6: HITL Approval Enforcement (single-use atomic consume)
            if decision.requires_hitl:
                if approval_id is None:
                    created_approval = await approval_repo.create_approval(
                        tenant_id=principal.tenant_id,
                        requested_by=principal.sub,
                        tool_name=tool_name,
                        tool_schema_hash=tool_entry.schema_hash,
                        args_hash=args_hash,
                        args_redacted=args_redacted,
                        risk_level=decision.risk_level,
                        ttl_seconds=policy.defaults.approval_ttl_seconds,
                        incident_id=incident_id,
                        now=now,
                    )
                    metrics.hitl_approvals_total.labels(
                        status="pending",
                        risk_level=decision.risk_level,
                    ).inc()
                    metrics.tool_calls_total.labels(
                        tool_name=tool_name,
                        decision="approval_required",
                        tenant_id=principal.tenant_id,
                    ).inc()
                    await audit_repo.append_event(
                        tenant_id=principal.tenant_id,
                        event_type="approval_requested",
                        actor_sub=principal.sub,
                        correlation_id=correlation_id,
                        tool_name=tool_name,
                        args_hash=args_hash,
                        decision="approval_required",
                        policy_rule_id=decision.rule_id,
                        payload={
                            "approval_id": created_approval.id,
                            "args_redacted": args_redacted,
                            "risk_level": decision.risk_level,
                        },
                        now=now,
                    )
                    await session.commit()
                    return _error_result(
                        ErrorCode.APPROVAL_REQUIRED,
                        f"Human approval required before executing '{tool_name}'",
                        {
                            "approval_id": created_approval.id,
                            "risk_level": decision.risk_level,
                            "expires_at": created_approval.expires_at.isoformat(),
                            "args_hash": args_hash,
                        },
                    )

                try:
                    await approval_repo.consume_approved_atomic(
                        approval_id=approval_id,
                        tenant_id=principal.tenant_id,
                        requested_by=principal.sub,
                        tool_name=tool_name,
                        args_hash=args_hash,
                        now=now,
                    )
                except ApprovalError as exc:
                    metrics.tool_calls_total.labels(
                        tool_name=tool_name,
                        decision="denied",
                        tenant_id=principal.tenant_id,
                    ).inc()
                    await audit_repo.append_event(
                        tenant_id=principal.tenant_id,
                        event_type="tool_call",
                        actor_sub=principal.sub,
                        correlation_id=correlation_id,
                        tool_name=tool_name,
                        args_hash=args_hash,
                        decision=exc.code.value.lower(),
                        policy_rule_id=decision.rule_id,
                        payload={"approval_id": approval_id, "reason": exc.message},
                        now=now,
                    )
                    await session.commit()
                    return _error_result(exc.code, exc.message, {"approval_id": approval_id})

                metrics.hitl_approvals_total.labels(
                    status="consumed",
                    risk_level=decision.risk_level,
                ).inc()

            # Step 7: Incident Budget Enforcement + Scoped Idempotency Claim
            if incident_id is not None:
                incident = await incident_repo.get(incident_id, principal.tenant_id)
                if incident is None:
                    await session.rollback()
                    return _error_result(
                        ErrorCode.NOT_FOUND,
                        f"Incident '{incident_id}' not found for tenant",
                        {"incident_id": incident_id},
                    )
                try:
                    await budget_repo.check_and_increment_tool_call(
                        tenant_id=principal.tenant_id,
                        incident_id=incident_id,
                        max_tool_calls=policy.defaults.max_tool_calls_per_incident,
                        max_cost_microusd=policy.defaults.max_cost_microusd_per_incident,
                        now=now,
                    )
                except GuardrailError as exc:
                    metrics.tool_calls_total.labels(
                        tool_name=tool_name,
                        decision="budget_exceeded",
                        tenant_id=principal.tenant_id,
                    ).inc()
                    await audit_repo.append_event(
                        tenant_id=principal.tenant_id,
                        event_type="tool_call",
                        actor_sub=principal.sub,
                        correlation_id=correlation_id,
                        tool_name=tool_name,
                        args_hash=args_hash,
                        decision="budget_exceeded",
                        policy_rule_id=decision.rule_id,
                        payload={"incident_id": incident_id, "reason": exc.message},
                        now=now,
                    )
                    await session.commit()
                    return _error_result(exc.code, exc.message, {"incident_id": incident_id})

            if idempotency_key is not None:
                claim_status, claim_entry = await idem_repo.claim_or_get(
                    tenant_id=principal.tenant_id,
                    idempotency_key=idempotency_key,
                    tool_name=tool_name,
                    args_hash=args_hash,
                    ttl_seconds=policy.defaults.idempotency_ttl_seconds,
                    lease_seconds=effective_lease_seconds,
                    now=now,
                )
                if claim_status == "conflict":
                    await session.rollback()
                    return _error_result(
                        ErrorCode.IDEMPOTENCY_CONFLICT,
                        "Idempotency-Key already bound to different tool or arguments",
                        {"idempotency_key": idempotency_key},
                    )
                if claim_status == "in_progress":
                    await session.rollback()
                    return _error_result(
                        ErrorCode.IDEMPOTENCY_IN_PROGRESS,
                        "Request with this Idempotency-Key is currently in progress",
                        {"idempotency_key": idempotency_key},
                    )
                if claim_status == "replay" and claim_entry.response_payload is not None:
                    cached = dict(claim_entry.response_payload)
                    await session.commit()
                    return types.ServerResult(
                        types.CallToolResult(
                            content=[types.TextContent(type="text", text=json.dumps(cached))],
                            structuredContent=cached,
                            isError=False,
                        )
                    )

            # Step 8: Outbound Redaction (write tools) & Downstream Execution
            is_read = _is_untrusted_read_tool(tool_name)
            outbound_args = dict(arguments) if is_read else dict(args_redacted)
            if _tool_accepts_tenant_id(tool_entry):
                outbound_args["tenant_id"] = principal.tenant_id
            if not is_read:
                _record_redaction_metrics(metrics, outbound_summary, direction="outbound")

            # Persist pre-execution budget & idempotency claim before downstream I/O
            # so concurrent requests observe in_progress and shared SQLite pools don't roll it back.
            await session.commit()

            started = monotonic_clock()
            try:
                with trace_mcp_tool_call(tool_name, "allow", principal.tenant_id):
                    raw_response = await downstream.call_tool(tool_name, outbound_args)
            except GuardrailError as exc:
                if idempotency_key is not None:
                    await idem_repo.fail(
                        principal.tenant_id,
                        idempotency_key,
                        {"code": exc.code.value, "message": exc.message},
                        now=utc_clock(),
                    )
                metrics.tool_calls_total.labels(
                    tool_name=tool_name,
                    decision="downstream_error",
                    tenant_id=principal.tenant_id,
                ).inc()
                await audit_repo.append_event(
                    tenant_id=principal.tenant_id,
                    event_type="tool_call",
                    actor_sub=principal.sub,
                    correlation_id=correlation_id,
                    tool_name=tool_name,
                    args_hash=args_hash,
                    decision="downstream_error",
                    policy_rule_id=decision.rule_id,
                    payload={"error": exc.message, "details": exc.details},
                    now=utc_clock(),
                )
                await session.commit()
                return _error_result(exc.code, exc.message, exc.details)

            elapsed = max(0.0, monotonic_clock() - started)

            # Step 9: Inbound Redaction, Prompt-Injection Sanitization, Idempotency & Audit
            redacted_response, inbound_summary = redact_value(raw_response)
            _record_redaction_metrics(metrics, inbound_summary, direction="inbound")

            final_payload: dict[str, Any]
            if is_read:
                wrapped, scan_result = sanitize_and_wrap_untrusted(
                    redacted_response,
                    source=tool_name,
                )
                if scan_result.suspicious:
                    for pattern in scan_result.matched_patterns:
                        metrics.injection_signals_total.labels(
                            source=tool_name,
                            pattern=pattern,
                        ).inc()
                    await audit_repo.append_event(
                        tenant_id=principal.tenant_id,
                        event_type="injection_signal",
                        actor_sub=principal.sub,
                        correlation_id=correlation_id,
                        tool_name=tool_name,
                        args_hash=args_hash,
                        decision="flagged",
                        policy_rule_id=decision.rule_id,
                        payload={
                            "source": tool_name,
                            "matched_patterns": scan_result.matched_patterns,
                            "risk_score": scan_result.risk_score,
                            "classifier_score": scan_result.classifier_score,
                            "delimiters_neutralized": scan_result.delimiters_neutralized,
                        },
                        now=utc_clock(),
                    )

                sanitized_content = wrapped.get("content")
                if isinstance(sanitized_content, dict):
                    final_payload = dict(sanitized_content)
                    final_payload["_provenance"] = {
                        "untrusted": True,
                        "source": tool_name,
                        "injection_detected": scan_result.suspicious,
                        "injection_signals": scan_result.matched_patterns,
                        "risk_score": scan_result.risk_score,
                        "classifier_score": scan_result.classifier_score,
                        "delimiters_neutralized": scan_result.delimiters_neutralized,
                    }
                else:
                    final_payload = wrapped
            elif isinstance(redacted_response, dict):
                final_payload = dict(redacted_response)
            else:
                final_payload = {"result": redacted_response}

            if idempotency_key is not None:
                await idem_repo.complete(
                    principal.tenant_id,
                    idempotency_key,
                    final_payload,
                    now=utc_clock(),
                )

            audit_payload: dict[str, Any] = {
                "args_redacted": args_redacted,
                "incident_id": incident_id,
                "approval_id": approval_id,
                "outbound_redactions": outbound_summary.redacted_count,
                "inbound_redactions": inbound_summary.redacted_count,
            }
            if tenant_id_overridden:
                audit_payload["tenant_id_overridden"] = True

            await audit_repo.append_event(
                tenant_id=principal.tenant_id,
                event_type="tool_call",
                actor_sub=principal.sub,
                correlation_id=correlation_id,
                tool_name=tool_name,
                args_hash=args_hash,
                decision="allowed",
                policy_rule_id=decision.rule_id,
                payload=audit_payload,
                now=utc_clock(),
            )
            await session.commit()

        metrics.tool_latency_seconds.labels(tool_name=tool_name).observe(elapsed)
        metrics.tool_calls_total.labels(
            tool_name=tool_name,
            decision="allowed",
            tenant_id=principal.tenant_id,
        ).inc()

        return types.ServerResult(
            types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps(final_payload))],
                structuredContent=final_payload,
                isError=False,
            )
        )

    server.request_handlers[types.ListToolsRequest] = handle_list_tools
    server.request_handlers[types.CallToolRequest] = handle_call_tool
    return server
