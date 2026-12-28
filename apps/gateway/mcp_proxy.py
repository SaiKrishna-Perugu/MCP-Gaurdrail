"""North-facing MCP low-level Server implementing the 9-step deterministic guardrail pipeline."""

import json
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import jsonschema
import sqlalchemy as sa
from mcp import types
from mcp.server.lowlevel import Server
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from apps.gateway.auth import RequestContext, request_context_var
from apps.gateway.downstream.client import DownstreamClientManager
from apps.gateway.downstream.registry import DownstreamToolEntry
from apps.gateway.injection_signals import record_injection_signal
from apps.gateway.metrics import GatewayMetrics, normalize_tool_name
from apps.gateway.notifications import queue_approval_email
from apps.gateway.policy import PolicyEngine
from apps.gateway.rate_limit import AsyncRateLimiter
from apps.shared.canonical import (
    CanonicalizationError,
    build_idempotency_marker,
    compute_args_fingerprint,
)
from apps.shared.contracts import (
    MAX_APPROVAL_ID_LEN,
    MAX_IDEMPOTENCY_KEY_LEN,
    MAX_INCIDENT_ID_LEN,
    MAX_TOOL_NAME_LEN,
    ErrorCode,
    GuardrailError,
    validate_bounded_identifier,
)
from apps.shared.db.models import Approval, IdempotencyLedger
from apps.shared.db.repositories import (
    ApprovalError,
    ApprovalRepo,
    AuditRepo,
    BudgetRepo,
    IdempotencyRepo,
    IncidentRepo,
)
from apps.shared.injection import sanitize_and_wrap_untrusted, tag_untrusted
from apps.shared.redaction import RedactionSummary, redact_value
from apps.shared.telemetry import get_logger, trace_mcp_tool_call
from apps.shared.tool_names import is_read_tool

logger = get_logger(__name__)

_RECONCILABLE_GITHUB_WRITE_TOOLS: frozenset[str] = frozenset(
    {
        "github__post_pr_comment",
        "github__create_issue",
        "github__merge_pr",
        "github__update_branch_protection",
    }
)
_MARKER_APPEND_TOOLS: frozenset[str] = frozenset(
    {
        "github__post_pr_comment",
        "github__create_issue",
    }
)


def _metric_tool_name(downstream: DownstreamClientManager, tool_name: str) -> str:
    return normalize_tool_name(tool_name, downstream.known_tool_names())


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


def _meta_raw_str(meta: types.RequestParams.Meta | None, key: str) -> str | None:
    if meta is None:
        return None
    extra = meta.model_extra or {}
    val = extra.get(key)
    if isinstance(val, str):
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in val) or val.strip():
            return val
    elif val is not None:
        raise GuardrailError(
            ErrorCode.VALIDATION_ERROR,
            f"_meta.{key} must be a string",
            status_code=400,
        )
    return None


def _error_result(
    code: ErrorCode,
    message: str,
    details: dict[str, Any] | None = None,
    *,
    untrusted: bool = False,
) -> types.ServerResult:
    payload: dict[str, Any] = {
        "code": code.value,
        "message": message,
        "details": details or {},
    }
    text = json.dumps(payload)
    return types.ServerResult(
        types.CallToolResult(
            content=[
                types.TextContent(type="text", text=tag_untrusted(text) if untrusted else text)
            ],
            structuredContent=payload,
            isError=True,
        )
    )


def _cached_result(payload: dict[str, Any]) -> types.ServerResult:
    """Return downstream data. Its text form is tagged, because models usually read that one."""
    return types.ServerResult(
        types.CallToolResult(
            content=[types.TextContent(type="text", text=tag_untrusted(json.dumps(payload)))],
            structuredContent=payload,
            isError=False,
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
    stmt = (
        sa.select(IdempotencyLedger)
        .where(
            IdempotencyLedger.tenant_id == tenant_id,
            IdempotencyLedger.idempotency_key == idempotency_key,
        )
        .execution_options(populate_existing=True)
    )
    entry = (await session.execute(stmt)).scalar_one_or_none()
    if (
        entry is not None
        and entry.expires_at <= now
        and entry.status not in ("unknown", "in_progress")
    ):
        # Unsettled writes never expire: they must be reconciled before any retry.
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
    connectors: frozenset[str] = frozenset(),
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

        # Ingress validation: bounded identifiers & control-character checks
        try:
            tool_name = validate_bounded_identifier(req.params.name, MAX_TOOL_NAME_LEN, "tool_name")
            raw_approval = ctx.approval_id or _meta_raw_str(req.params.meta, "approval_id")
            approval_id = (
                validate_bounded_identifier(raw_approval, MAX_APPROVAL_ID_LEN, "approval_id")
                if raw_approval is not None
                else None
            )
            raw_idem = ctx.idempotency_key or _meta_raw_str(req.params.meta, "idempotency_key")
            idempotency_key = (
                validate_bounded_identifier(raw_idem, MAX_IDEMPOTENCY_KEY_LEN, "idempotency_key")
                if raw_idem is not None
                else None
            )
            raw_incident = ctx.incident_id or _meta_raw_str(req.params.meta, "incident_id")
            incident_id = (
                validate_bounded_identifier(raw_incident, MAX_INCIDENT_ID_LEN, "incident_id")
                if raw_incident is not None
                else None
            )
        except GuardrailError as exc:
            return _error_result(exc.code, exc.message, exc.details)

        metric_tool = _metric_tool_name(downstream, tool_name)
        arguments: dict[str, Any] = dict(req.params.arguments or {})
        caller_tenant_id = arguments.pop("tenant_id", None)
        tenant_id_overridden = (
            caller_tenant_id is not None and caller_tenant_id != principal.tenant_id
        )

        raw_redacted, outbound_summary = redact_value(arguments)
        args_redacted: dict[str, Any] = (
            raw_redacted if isinstance(raw_redacted, dict) else {"value": raw_redacted}
        )

        # Step 1: Sliding-window rate limit check
        try:
            await rate_limiter.check_or_raise(principal.tenant_id, principal.sub)
        except GuardrailError as exc:
            metrics.tool_calls_total.labels(
                tool_name=metric_tool,
                decision="rate_limited",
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
                tool_name=metric_tool,
                decision="denied",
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
                tool_name=metric_tool,
                decision="incident_id_required",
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
            metrics.tool_calls_total.labels(
                tool_name=metric_tool,
                decision="not_found",
            ).inc()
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
                tool_name=metric_tool,
                decision="validation_error",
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

        # A lost reply may be retried under a fresh key. Continue the caller's identical
        # unresolved write under its original key instead of executing it a second time.
        if idempotency_key is not None and not is_read_tool(tool_name):
            async with session_factory() as session:
                adopt_now = utc_clock()
                if (
                    await _peek_idempotency(
                        session, principal.tenant_id, idempotency_key, adopt_now
                    )
                    is None
                ):
                    unresolved = await IdempotencyRepo(session).find_unresolved_write(
                        principal.tenant_id,
                        principal.sub,
                        tool_name,
                        args_hash,
                        window_seconds=policy.defaults.idempotency_ttl_seconds,
                        now=adopt_now,
                    )
                    if unresolved is not None and unresolved.idempotency_key != idempotency_key:
                        await AuditRepo(session).append_event(
                            tenant_id=principal.tenant_id,
                            event_type="tool_call",
                            actor_sub=principal.sub,
                            correlation_id=correlation_id,
                            tool_name=tool_name,
                            args_hash=args_hash,
                            decision="idempotency_key_adopted",
                            policy_rule_id=decision.rule_id,
                            payload={
                                "requested_idempotency_key": idempotency_key,
                                "idempotency_key": unresolved.idempotency_key,
                            },
                            now=adopt_now,
                        )
                        idempotency_key = unresolved.idempotency_key
                        await session.commit()

        dedupe_marker = (
            build_idempotency_marker(
                principal.tenant_id,
                idempotency_key,
                tool_name,
                args_hash,
            )
            if idempotency_key is not None
            else None
        )

        # Step 5: Idempotency key requirement, non-mutating peek, and unknown reconciliation
        if decision.require_idempotency_key and not idempotency_key:
            metrics.tool_calls_total.labels(
                tool_name=metric_tool,
                decision="idempotency_key_required",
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
            retry_from_unknown = False

            if idempotency_key is not None:
                existing_idem = await _peek_idempotency(
                    session, principal.tenant_id, idempotency_key, now
                )
                if existing_idem is not None:
                    actor_conflict = (
                        existing_idem.actor_sub is not None
                        and existing_idem.actor_sub != principal.sub
                    )
                    if (
                        existing_idem.tool_name != tool_name
                        or existing_idem.args_hash != args_hash
                        or actor_conflict
                    ):
                        metrics.tool_calls_total.labels(
                            tool_name=metric_tool,
                            decision="idempotency_conflict",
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
                            "Idempotency-Key already bound to different tool, actor, or arguments",
                            {"idempotency_key": idempotency_key},
                        )

                    if existing_idem.status == "in_progress":
                        if (
                            existing_idem.lease_expires_at is None
                            or existing_idem.lease_expires_at > now
                        ):
                            return _error_result(
                                ErrorCode.IDEMPOTENCY_IN_PROGRESS,
                                "Request with this Idempotency-Key is currently in progress",
                                {"idempotency_key": idempotency_key},
                            )
                        transitioned = await idem_repo.mark_expired_lease_unknown(
                            principal.tenant_id, idempotency_key, now=now
                        )
                        await session.commit()
                        if transitioned is not None:
                            existing_idem = transitioned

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
                                tool_name=metric_tool,
                                decision="idempotent_replay",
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
                            return _cached_result(dict(existing_idem.response_payload))

                    if existing_idem.status == "unknown":
                        if tool_name in _RECONCILABLE_GITHUB_WRITE_TOOLS:
                            since_ts = (existing_idem.created_at - timedelta(minutes=1)).strftime(
                                "%Y-%m-%dT%H:%M:%SZ"
                            )
                            rec_payload: dict[str, Any] = {
                                "action": tool_entry.raw_name,
                                "repo": arguments.get("repo"),
                                "dedupe_marker": existing_idem.dedupe_marker or dedupe_marker,
                                "pr_number": arguments.get("pr_number"),
                                "head_sha": arguments.get("head_sha"),
                                "branch": arguments.get("branch"),
                                "enforce_admins": arguments.get("enforce_admins"),
                                "since": since_ts,
                            }
                            try:
                                rec = await downstream.reconcile_github_write(rec_payload)
                            except GuardrailError as rec_exc:
                                await idem_repo.record_reconcile_attempt(
                                    principal.tenant_id, idempotency_key, now=now
                                )
                                metrics.tool_calls_total.labels(
                                    tool_name=metric_tool,
                                    decision="idempotency_outcome_unknown",
                                ).inc()
                                await audit_repo.append_event(
                                    tenant_id=principal.tenant_id,
                                    event_type="tool_call",
                                    actor_sub=principal.sub,
                                    correlation_id=correlation_id,
                                    tool_name=tool_name,
                                    args_hash=args_hash,
                                    decision="idempotency_outcome_unknown",
                                    policy_rule_id=decision.rule_id,
                                    payload={
                                        "idempotency_key": idempotency_key,
                                        "reason": rec_exc.message,
                                    },
                                    now=now,
                                )
                                await session.commit()
                                return _error_result(
                                    ErrorCode.IDEMPOTENCY_OUTCOME_UNKNOWN,
                                    f"Unable to verify prior write outcome: {rec_exc.message}",
                                    {"idempotency_key": idempotency_key},
                                )

                            rec_status = rec.get("status")
                            if rec_status == "found":
                                raw_rec_payload = dict(rec.get("payload") or {})
                                redacted_rec, rec_summary = redact_value(raw_rec_payload)
                                _record_redaction_metrics(metrics, rec_summary, direction="inbound")
                                final_rec_payload = (
                                    dict(redacted_rec)
                                    if isinstance(redacted_rec, dict)
                                    else {"result": redacted_rec}
                                )
                                await idem_repo.complete(
                                    principal.tenant_id,
                                    idempotency_key,
                                    final_rec_payload,
                                    now=utc_clock(),
                                )
                                metrics.tool_calls_total.labels(
                                    tool_name=metric_tool,
                                    decision="idempotent_replay",
                                ).inc()
                                await audit_repo.append_event(
                                    tenant_id=principal.tenant_id,
                                    event_type="tool_call",
                                    actor_sub=principal.sub,
                                    correlation_id=correlation_id,
                                    tool_name=tool_name,
                                    args_hash=args_hash,
                                    decision="idempotent_reconciled",
                                    policy_rule_id=decision.rule_id,
                                    payload={"idempotency_key": idempotency_key},
                                    now=utc_clock(),
                                )
                                await session.commit()
                                return _cached_result(final_rec_payload)

                            if rec_status == "conflict":
                                await idem_repo.record_reconcile_attempt(
                                    principal.tenant_id, idempotency_key, now=now
                                )
                                metrics.tool_calls_total.labels(
                                    tool_name=metric_tool,
                                    decision="idempotency_conflict",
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
                                        "reason": rec.get("message"),
                                    },
                                    now=now,
                                )
                                await session.commit()
                                return _error_result(
                                    ErrorCode.IDEMPOTENCY_CONFLICT,
                                    str(
                                        rec.get("message")
                                        or "Downstream state conflicts with idempotent retry"
                                    ),
                                    {"idempotency_key": idempotency_key},
                                )

                            # rec_status == "not_found" -> enforce grace period before retry
                            grace_delta = timedelta(
                                seconds=max(0, policy.defaults.idempotency_reconcile_grace_seconds)
                            )
                            if existing_idem.updated_at > now - grace_delta:
                                metrics.tool_calls_total.labels(
                                    tool_name=metric_tool,
                                    decision="idempotency_outcome_unknown",
                                ).inc()
                                await audit_repo.append_event(
                                    tenant_id=principal.tenant_id,
                                    event_type="tool_call",
                                    actor_sub=principal.sub,
                                    correlation_id=correlation_id,
                                    tool_name=tool_name,
                                    args_hash=args_hash,
                                    decision="idempotency_outcome_unknown",
                                    policy_rule_id=decision.rule_id,
                                    payload={
                                        "idempotency_key": idempotency_key,
                                        "reason": "Awaiting reconciliation grace period",
                                    },
                                    now=now,
                                )
                                await idem_repo.record_reconcile_attempt(
                                    principal.tenant_id, idempotency_key, now=now
                                )
                                await session.commit()
                                return _error_result(
                                    ErrorCode.IDEMPOTENCY_OUTCOME_UNKNOWN,
                                    (
                                        "Previous write outcome is unknown; "
                                        "retry after reconciliation grace period"
                                    ),
                                    {"idempotency_key": idempotency_key},
                                )
                            retry_from_unknown = True
                        else:
                            await idem_repo.record_reconcile_attempt(
                                principal.tenant_id, idempotency_key, now=now
                            )
                            metrics.tool_calls_total.labels(
                                tool_name=metric_tool,
                                decision="idempotency_outcome_unknown",
                            ).inc()
                            await audit_repo.append_event(
                                tenant_id=principal.tenant_id,
                                event_type="tool_call",
                                actor_sub=principal.sub,
                                correlation_id=correlation_id,
                                tool_name=tool_name,
                                args_hash=args_hash,
                                decision="idempotency_outcome_unknown",
                                policy_rule_id=decision.rule_id,
                                payload={
                                    "idempotency_key": idempotency_key,
                                    "reason": "Outcome unknown; tool lacks automatic reconciler",
                                },
                                now=now,
                            )
                            await session.commit()
                            return _error_result(
                                ErrorCode.IDEMPOTENCY_OUTCOME_UNKNOWN,
                                (
                                    "Previous write outcome is unknown and cannot be "
                                    "automatically reconciled"
                                ),
                                {"idempotency_key": idempotency_key},
                            )

            # Step 6a: Non-consuming HITL validation (or read-only budget check before request)
            if decision.requires_hitl:
                if approval_id is None:
                    try:
                        await budget_repo.check_budgets_available(
                            tenant_id=principal.tenant_id,
                            actor_sub=principal.sub,
                            incident_id=incident_id,
                            max_calls_incident=policy.defaults.max_tool_calls_per_incident,
                            max_cost_incident=policy.defaults.max_cost_microusd_per_incident,
                            max_calls_agent_daily=policy.defaults.max_daily_tool_calls_per_agent,
                            max_cost_agent_daily=policy.defaults.max_daily_cost_microusd_per_agent,
                            max_calls_tenant_daily=policy.defaults.max_daily_tool_calls_per_tenant,
                            max_cost_tenant_daily=(
                                policy.defaults.max_daily_cost_microusd_per_tenant
                            ),
                            now=now,
                        )
                    except GuardrailError as exc:
                        metrics.tool_calls_total.labels(
                            tool_name=metric_tool,
                            decision="budget_exceeded",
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
                        return _error_result(exc.code, exc.message, exc.details)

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
                    await queue_approval_email(session, connectors, created_approval, now=now)
                    metrics.hitl_approvals_total.labels(
                        status="pending",
                        risk_level=decision.risk_level,
                    ).inc()
                    metrics.tool_calls_total.labels(
                        tool_name=metric_tool,
                        decision="approval_required",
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
                    await approval_repo.validate_consumable(
                        approval_id=approval_id,
                        tenant_id=principal.tenant_id,
                        requested_by=principal.sub,
                        tool_name=tool_name,
                        args_hash=args_hash,
                        now=now,
                    )
                except ApprovalError as exc:
                    metrics.tool_calls_total.labels(
                        tool_name=metric_tool,
                        decision="denied",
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

            # Step 7a: Incident verification + atomic multi-scope budget enforcement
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
                await budget_repo.check_and_increment_budgets(
                    tenant_id=principal.tenant_id,
                    actor_sub=principal.sub,
                    incident_id=incident_id,
                    max_calls_incident=policy.defaults.max_tool_calls_per_incident,
                    max_cost_incident=policy.defaults.max_cost_microusd_per_incident,
                    max_calls_agent_daily=policy.defaults.max_daily_tool_calls_per_agent,
                    max_cost_agent_daily=policy.defaults.max_daily_cost_microusd_per_agent,
                    max_calls_tenant_daily=policy.defaults.max_daily_tool_calls_per_tenant,
                    max_cost_tenant_daily=policy.defaults.max_daily_cost_microusd_per_tenant,
                    now=now,
                )
            except GuardrailError as exc:
                await session.rollback()
                metrics.tool_calls_total.labels(
                    tool_name=metric_tool,
                    decision="budget_exceeded",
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
                return _error_result(exc.code, exc.message, exc.details)

            # Step 7b: Atomic scoped idempotency claim
            if idempotency_key is not None:
                if retry_from_unknown:
                    claim_status, claim_entry = await idem_repo.claim_unknown_retry(
                        tenant_id=principal.tenant_id,
                        idempotency_key=idempotency_key,
                        tool_name=tool_name,
                        args_hash=args_hash,
                        lease_seconds=effective_lease_seconds,
                        now=now,
                        grace_seconds=policy.defaults.idempotency_reconcile_grace_seconds,
                        actor_sub=principal.sub,
                        ttl_seconds=policy.defaults.idempotency_ttl_seconds,
                    )
                else:
                    claim_status, claim_entry = await idem_repo.claim_or_get(
                        tenant_id=principal.tenant_id,
                        idempotency_key=idempotency_key,
                        tool_name=tool_name,
                        args_hash=args_hash,
                        ttl_seconds=policy.defaults.idempotency_ttl_seconds,
                        lease_seconds=effective_lease_seconds,
                        now=now,
                        actor_sub=principal.sub,
                        dedupe_marker=dedupe_marker,
                    )
                if claim_status == "conflict":
                    await session.rollback()
                    metrics.tool_calls_total.labels(
                        tool_name=metric_tool,
                        decision="idempotency_conflict",
                    ).inc()
                    return _error_result(
                        ErrorCode.IDEMPOTENCY_CONFLICT,
                        "Idempotency-Key already bound to different tool, actor, or arguments",
                        {"idempotency_key": idempotency_key},
                    )
                if claim_status == "in_progress":
                    await session.rollback()
                    return _error_result(
                        ErrorCode.IDEMPOTENCY_IN_PROGRESS,
                        "Request with this Idempotency-Key is currently in progress",
                        {"idempotency_key": idempotency_key},
                    )
                if claim_status == "unknown":
                    await session.rollback()
                    return _error_result(
                        ErrorCode.IDEMPOTENCY_OUTCOME_UNKNOWN,
                        "Previous write outcome is unknown; awaiting reconciliation grace period",
                        {"idempotency_key": idempotency_key},
                    )
                if claim_status == "replay" and claim_entry.response_payload is not None:
                    await session.rollback()
                    return _cached_result(dict(claim_entry.response_payload))

            # Step 6b: Single-use atomic HITL approval consume (after budgets & idempotency succeed)
            if decision.requires_hitl and approval_id is not None:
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
                    await session.rollback()
                    metrics.tool_calls_total.labels(
                        tool_name=metric_tool,
                        decision="denied",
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

            # Step 8: Outbound Redaction (write tools), dedupe marker injection, & Downstream I/O
            is_read = is_read_tool(tool_name)
            outbound_args = dict(arguments) if is_read else dict(args_redacted)
            if _tool_accepts_tenant_id(tool_entry):
                outbound_args["tenant_id"] = principal.tenant_id
            if not is_read:
                _record_redaction_metrics(metrics, outbound_summary, direction="outbound")
                if dedupe_marker is not None and tool_name in _MARKER_APPEND_TOOLS:
                    marker_comment = f"\n\n<!-- mcp-guardrail-idempotency:{dedupe_marker} -->"
                    outbound_args["body"] = f"{outbound_args.get('body', '')}{marker_comment}"

            # Persist pre-execution budget, idempotency claim, and consumed approval before I/O
            await session.commit()

            started = monotonic_clock()
            try:
                with trace_mcp_tool_call(tool_name, "allow", principal.tenant_id):
                    raw_response = await downstream.call_tool(tool_name, outbound_args)
            except GuardrailError as exc:
                write_outcome = str(exc.details.get("write_outcome") or "unknown")
                # The message can repeat text from outside, so treat it like any tool result.
                redacted_error, error_summary = redact_value(exc.message)
                _record_redaction_metrics(metrics, error_summary, direction="inbound")
                wrapped_error, error_scan = sanitize_and_wrap_untrusted(
                    redacted_error, source=tool_name
                )
                error_message = str(wrapped_error["content"])
                if idempotency_key is not None:
                    if not is_read and write_outcome not in {"not_sent", "rejected"}:
                        await idem_repo.mark_unknown(
                            principal.tenant_id,
                            idempotency_key,
                            {
                                "code": exc.code.value,
                                "message": error_message,
                                "write_outcome": write_outcome,
                            },
                            now=utc_clock(),
                        )
                    else:
                        await idem_repo.fail(
                            principal.tenant_id,
                            idempotency_key,
                            {
                                "code": exc.code.value,
                                "message": error_message,
                                "write_outcome": write_outcome,
                            },
                            now=utc_clock(),
                        )
                metrics.tool_calls_total.labels(
                    tool_name=metric_tool,
                    decision="downstream_error",
                ).inc()
                await record_injection_signal(
                    session,
                    metrics,
                    error_scan,
                    tenant_id=principal.tenant_id,
                    actor_sub=principal.sub,
                    correlation_id=correlation_id,
                    incident_id=incident_id,
                    tool_name=tool_name,
                    args_hash=args_hash,
                    policy_rule_id=decision.rule_id,
                    now=utc_clock(),
                )
                await audit_repo.append_event(
                    tenant_id=principal.tenant_id,
                    event_type="tool_call",
                    actor_sub=principal.sub,
                    correlation_id=correlation_id,
                    tool_name=tool_name,
                    args_hash=args_hash,
                    decision="downstream_error",
                    policy_rule_id=decision.rule_id,
                    payload={"error": error_message, "details": exc.details},
                    now=utc_clock(),
                )
                await session.commit()
                return _error_result(exc.code, error_message, exc.details, untrusted=True)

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
                await record_injection_signal(
                    session,
                    metrics,
                    scan_result,
                    tenant_id=principal.tenant_id,
                    actor_sub=principal.sub,
                    correlation_id=correlation_id,
                    incident_id=incident_id,
                    tool_name=tool_name,
                    args_hash=args_hash,
                    policy_rule_id=decision.rule_id,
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

        metrics.tool_latency_seconds.labels(tool_name=metric_tool).observe(elapsed)
        metrics.tool_calls_total.labels(
            tool_name=metric_tool,
            decision="allowed",
        ).inc()

        return _cached_result(final_payload)

    server.request_handlers[types.ListToolsRequest] = handle_list_tools
    server.request_handlers[types.CallToolRequest] = handle_call_tool
    return server
