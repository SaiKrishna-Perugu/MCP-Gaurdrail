"""Stateful single-agent LangGraph incident triage workflow with isolated HITL interrupt."""

import asyncio
import uuid
from collections.abc import Awaitable, Callable, Sequence
from typing import Any

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph
from langgraph.types import interrupt

from apps.agent_worker.llm_adapter import ResilientLLMRouter, synthesize_triage_report
from apps.agent_worker.mcp_client import McpToolClient, ToolCallResponse
from apps.agent_worker.state import (
    PendingAction,
    PendingApproval,
    ToolObservation,
    TriageState,
)
from apps.shared.contracts import TriageReport
from apps.shared.telemetry import get_logger
from apps.shared.tool_names import is_read_tool

logger = get_logger(__name__)

_HITL_ERROR_CODES: frozenset[str] = frozenset({"APPROVAL_REQUIRED", "HITL_APPROVAL_REQUIRED"})
_TERMINAL_STATUSES: frozenset[str] = frozenset(
    {"completed", "max_steps_reached", "budget_exceeded", "failed"}
)

# Waits between same-key retries of a write whose outcome is unknown. They outlast the
# gateway's reconciliation grace (10s) and, in total, its in-progress lease plus grace (70s).
DEFAULT_OUTCOME_RETRY_DELAYS: tuple[float, ...] = (2.0, 12.0, 30.0, 35.0)

# First-attempt errors that leave it unclear whether the write was applied.
_UNCERTAIN_WRITE_CODES: frozenset[str] = frozenset(
    {
        "DOWNSTREAM_ERROR",
        "INTERNAL_ERROR",
        "MCP_TOOL_ERROR",
        "IDEMPOTENCY_IN_PROGRESS",
        "IDEMPOTENCY_OUTCOME_UNKNOWN",
    }
)
# Outcomes the gateway reports when the write certainly did not happen.
_NOT_APPLIED_OUTCOMES: frozenset[str] = frozenset({"not_sent", "rejected"})
# Gateway errors that can only follow a reconciliation which found the write was not applied.
_RECONCILED_NOT_APPLIED_CODES: frozenset[str] = frozenset(
    {
        "APPROVAL_NOT_FOUND",
        "APPROVAL_EXPIRED",
        "APPROVAL_ALREADY_CONSUMED",
        "APPROVAL_NOT_APPROVED",
        "BUDGET_EXCEEDED",
    }
)


class WriteOutcomeUnknownError(RuntimeError):
    """A write may or may not have been applied, and bounded reconciliation did not settle it.

    Raised out of the graph so that the checkpoint stays on ``execute_tool``: retrying the run
    continues the same write under the same idempotency key.
    """


def _is_uncertain(resp: ToolCallResponse) -> bool:
    return (
        resp.is_error
        and resp.error_code in _UNCERTAIN_WRITE_CODES
        and resp.details.get("write_outcome") not in _NOT_APPLIED_OUTCOMES
    )


def _mint_idempotency_key(incident_id: str, step: int) -> str:
    return f"idem-{incident_id}-s{step}-{uuid.uuid4().hex[:12]}"


def build_triage_graph(
    mcp_client: McpToolClient,
    llm_router: ResilientLLMRouter,
    checkpointer: BaseCheckpointSaver[Any] | None = None,
    *,
    outcome_retry_delays: Sequence[float] = DEFAULT_OUTCOME_RETRY_DELAYS,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> CompiledStateGraph[TriageState, Any, TriageState, TriageState]:
    """Build and compile the single-agent LangGraph triage graph with checkpointing."""

    async def discover_tools(state: TriageState) -> dict[str, Any]:
        tools = await mcp_client.list_tools()
        updates: dict[str, Any] = {"available_tools": tools}
        if "tool_history" not in state:
            updates["tool_history"] = []
        if "step_count" not in state:
            updates["step_count"] = 0
        if "max_steps" not in state:
            updates["max_steps"] = 8
        if "total_prompt_tokens" not in state:
            updates["total_prompt_tokens"] = 0
        if "total_completion_tokens" not in state:
            updates["total_completion_tokens"] = 0
        if "total_cost_microusd" not in state:
            updates["total_cost_microusd"] = 0
        if "max_cost_microusd" not in state:
            updates["max_cost_microusd"] = 500_000
        return updates

    async def reason_step(state: TriageState) -> dict[str, Any]:
        step_count = int(state.get("step_count", 0))
        max_steps = int(state.get("max_steps", 8))
        if step_count >= max_steps:
            return {
                "final_status": "max_steps_reached",
                "pending_action": None,
                "pending_approval": None,
            }

        total_cost = int(state.get("total_cost_microusd", 0))
        max_cost = int(state.get("max_cost_microusd", 500_000))
        if total_cost >= max_cost:
            return {
                "final_status": "budget_exceeded",
                "pending_action": None,
                "pending_approval": None,
            }

        try:
            decision = await llm_router.decide(state)
        except Exception as exc:
            logger.error(
                "reason_step_llm_failed",
                incident_id=state.get("incident_id"),
                step=step_count,
                error=str(exc),
            )
            return {
                "final_status": "failed",
                "error_message": str(exc),
                "pending_action": None,
                "pending_approval": None,
            }

        new_step = step_count + 1
        new_prompt = int(state.get("total_prompt_tokens", 0)) + decision.usage.prompt_tokens
        new_completion = (
            int(state.get("total_completion_tokens", 0)) + decision.usage.completion_tokens
        )
        new_cost = total_cost + decision.usage.cost_microusd

        incident_id_raw = state.get("incident_id")
        incident_id_str = str(incident_id_raw).strip() if incident_id_raw else ""
        if incident_id_str and (
            decision.usage.prompt_tokens > 0
            or decision.usage.completion_tokens > 0
            or decision.usage.cost_microusd > 0
        ):
            try:
                usage_resp = await mcp_client.report_llm_usage(
                    incident_id_str,
                    prompt_tokens=decision.usage.prompt_tokens,
                    completion_tokens=decision.usage.completion_tokens,
                    cost_microusd=decision.usage.cost_microusd,
                    correlation_id=state.get("correlation_id"),
                )
            except Exception as exc:
                logger.error(
                    "reason_step_usage_report_failed",
                    incident_id=incident_id_str,
                    step=new_step,
                    error=str(exc),
                )
                return {
                    "step_count": new_step,
                    "total_prompt_tokens": new_prompt,
                    "total_completion_tokens": new_completion,
                    "total_cost_microusd": new_cost,
                    "final_status": "failed",
                    "error_message": f"Failed to report LLM usage to gateway: {exc}",
                    "pending_action": None,
                    "pending_approval": None,
                }
            if usage_resp.get("cost_cap_exceeded") is True:
                return {
                    "step_count": new_step,
                    "total_prompt_tokens": new_prompt,
                    "total_completion_tokens": new_completion,
                    "total_cost_microusd": new_cost,
                    "final_status": "budget_exceeded",
                    "pending_action": None,
                    "pending_approval": None,
                }

        if decision.action == "finalize" or not decision.tool_name:
            report_dict = decision.report.model_dump() if decision.report is not None else None
            return {
                "step_count": new_step,
                "total_prompt_tokens": new_prompt,
                "total_completion_tokens": new_completion,
                "total_cost_microusd": new_cost,
                "report": report_dict,
                "final_status": "completed",
                "pending_action": None,
                "pending_approval": None,
            }

        incident_id = incident_id_str or "inc"
        pending = PendingAction(
            tool_name=decision.tool_name,
            arguments=dict(decision.arguments),
            idempotency_key=_mint_idempotency_key(incident_id, new_step),
            rationale=decision.rationale,
        )
        return {
            "step_count": new_step,
            "total_prompt_tokens": new_prompt,
            "total_completion_tokens": new_completion,
            "total_cost_microusd": new_cost,
            "pending_action": pending.model_dump(),
            "pending_approval": None,
            "hitl_resolution": None,
        }

    async def _call(state: TriageState, pending: PendingAction) -> ToolCallResponse:
        return await mcp_client.call_tool(
            pending.tool_name,
            pending.arguments,
            idempotency_key=pending.idempotency_key,
            approval_id=pending.approval_id,
            incident_id=state.get("incident_id"),
            correlation_id=state.get("correlation_id"),
        )

    async def _call_write(state: TriageState, pending: PendingAction) -> ToolCallResponse:
        """Execute a write, retrying under the same key until its outcome is known."""
        uncertain_reason = ""
        for delay in (0.0, *outcome_retry_delays):
            if uncertain_reason:
                logger.warning(
                    "write_outcome_unknown_retrying",
                    incident_id=state.get("incident_id"),
                    tool_name=pending.tool_name,
                    idempotency_key=pending.idempotency_key,
                    delay_seconds=delay,
                    reason=uncertain_reason,
                )
                await sleep(delay)
            try:
                resp = await _call(state, pending)
            except Exception as exc:
                uncertain_reason = str(exc) or exc.__class__.__name__
                continue

            if _is_uncertain(resp):
                uncertain_reason = resp.error_message or str(resp.error_code)
                continue
            if not uncertain_reason or not resp.is_error:
                return resp
            if resp.error_code in _RECONCILED_NOT_APPLIED_CODES:
                message = f"Write was not applied: {uncertain_reason}"
                return ToolCallResponse(
                    tool_name=pending.tool_name,
                    is_error=True,
                    error_code="WRITE_NOT_APPLIED",
                    error_message=message,
                    payload={"code": "WRITE_NOT_APPLIED", "message": message},
                )
            if (
                resp.error_code in _HITL_ERROR_CODES
                or resp.error_code == "IDEMPOTENCY_CONFLICT"
                or resp.details.get("write_outcome") in _NOT_APPLIED_OUTCOMES
            ):
                return resp
            # Anything else (e.g. RATE_LIMITED) says nothing about the earlier attempt.

        raise WriteOutcomeUnknownError(
            f"Outcome of '{pending.tool_name}' is unknown "
            f"(idempotency_key={pending.idempotency_key}); verify it downstream before "
            f"repeating the write. Last error: {uncertain_reason}"
        )

    async def execute_tool(state: TriageState) -> dict[str, Any]:
        raw_pending = state.get("pending_action")
        if not raw_pending:
            return {
                "final_status": "failed",
                "error_message": "execute_tool invoked without pending_action",
                "pending_approval": None,
            }

        pending = PendingAction.model_validate(raw_pending)
        try:
            if is_read_tool(pending.tool_name):
                resp = await _call(state, pending)
            else:
                resp = await _call_write(state, pending)
        except WriteOutcomeUnknownError:
            raise
        except Exception as exc:
            obs = ToolObservation(
                step=int(state.get("step_count", 0)),
                tool_name=pending.tool_name,
                arguments=pending.arguments,
                idempotency_key=pending.idempotency_key,
                approval_id=pending.approval_id,
                is_error=True,
                error_code="MCP_CLIENT_ERROR",
                error_message=str(exc),
                payload={"error": str(exc)},
            )
            history = list(state.get("tool_history", []))
            history.append(obs.model_dump())
            return {
                "tool_history": history,
                "pending_action": None,
                "pending_approval": None,
                "hitl_resolution": None,
            }

        if resp.is_error and resp.error_code in _HITL_ERROR_CODES:
            approval_id = str(resp.details.get("approval_id") or "")
            pending_approval = PendingApproval(
                approval_id=approval_id,
                tool_name=pending.tool_name,
                arguments=pending.arguments,
                idempotency_key=pending.idempotency_key,
                risk_level=str(resp.details.get("risk_level") or "medium"),
                expires_at=(
                    str(resp.details["expires_at"])
                    if resp.details.get("expires_at") is not None
                    else None
                ),
                args_hash=(
                    str(resp.details["args_hash"])
                    if resp.details.get("args_hash") is not None
                    else None
                ),
                message=resp.error_message or "Human approval required before executing tool",
            )
            return {"pending_approval": pending_approval.model_dump()}

        provenance = (
            dict(resp.payload["_provenance"])
            if isinstance(resp.payload, dict) and isinstance(resp.payload.get("_provenance"), dict)
            else None
        )
        obs = ToolObservation(
            step=int(state.get("step_count", 0)),
            tool_name=pending.tool_name,
            arguments=pending.arguments,
            idempotency_key=pending.idempotency_key,
            approval_id=pending.approval_id,
            is_error=resp.is_error,
            error_code=resp.error_code,
            error_message=resp.error_message,
            payload=resp.payload,
            provenance=provenance,
        )
        history = list(state.get("tool_history", []))
        history.append(obs.model_dump())
        return {
            "tool_history": history,
            "pending_action": None,
            "pending_approval": None,
            "hitl_resolution": None,
        }

    async def await_hitl(state: TriageState) -> dict[str, Any]:
        # Pure interrupt node: performs zero external I/O so resume replays cleanly.
        pending_approval = state.get("pending_approval")
        raw_resolution = interrupt(pending_approval)
        resolution = (
            dict(raw_resolution)
            if isinstance(raw_resolution, dict)
            else {"decision": str(raw_resolution)}
        )
        decision = str(resolution.get("decision") or "rejected").strip().lower()
        resolution["decision"] = decision

        raw_pending_action = state.get("pending_action") or {}
        approval_id_val = resolution.get("approval_id") or (
            pending_approval.get("approval_id") if isinstance(pending_approval, dict) else None
        )
        resolved_approval_id = str(approval_id_val) if approval_id_val else None

        if decision == "approved":
            updated_action = dict(raw_pending_action)
            updated_action["approval_id"] = resolved_approval_id
            return {
                "hitl_resolution": resolution,
                "pending_action": updated_action,
                "pending_approval": None,
            }

        reason = str(resolution.get("reason") or "Rejected by human reviewer")
        obs = ToolObservation(
            step=int(state.get("step_count", 0)),
            tool_name=str(raw_pending_action.get("tool_name") or "unknown"),
            arguments=dict(raw_pending_action.get("arguments") or {}),
            idempotency_key=(
                str(raw_pending_action["idempotency_key"])
                if raw_pending_action.get("idempotency_key")
                else None
            ),
            approval_id=resolved_approval_id,
            is_error=True,
            error_code="HITL_REJECTED",
            error_message=f"Human reviewer rejected execution: {reason}",
            payload={"rejected": True, "reason": reason, "approval_id": resolved_approval_id},
        )
        history = list(state.get("tool_history", []))
        history.append(obs.model_dump())
        return {
            "hitl_resolution": resolution,
            "tool_history": history,
            "pending_action": None,
            "pending_approval": None,
        }

    async def finalize_incident(state: TriageState) -> dict[str, Any]:
        final_status = str(state.get("final_status") or "completed")
        raw_report = state.get("report")
        if raw_report is not None:
            report = TriageReport.model_validate(raw_report)
        else:
            report = synthesize_triage_report(state, list(state.get("tool_history", [])))
            if final_status == "max_steps_reached":
                report.warnings.append(
                    f"Stopped deterministically at max_steps={state.get('max_steps', 8)}."
                )
            elif final_status == "budget_exceeded":
                report.warnings.append(
                    f"Stopped at max_cost_microusd={state.get('max_cost_microusd', 500_000)}."
                )
            elif final_status == "failed" and state.get("error_message"):
                report.warnings.append(f"Agent failed: {state['error_message']}")
        return {
            "final_status": final_status,
            "report": report.model_dump(),
            "pending_action": None,
            "pending_approval": None,
        }

    def route_after_reason(state: TriageState) -> str:
        if state.get("final_status") in _TERMINAL_STATUSES or state.get("pending_action") is None:
            return "finalize_incident"
        return "execute_tool"

    def route_after_execute(state: TriageState) -> str:
        if state.get("final_status") == "failed":
            return "finalize_incident"
        if state.get("pending_approval") is not None:
            return "await_hitl"
        return "reason_step"

    def route_after_hitl(state: TriageState) -> str:
        resolution = state.get("hitl_resolution") or {}
        if resolution.get("decision") == "approved" and state.get("pending_action") is not None:
            return "execute_tool"
        return "reason_step"

    graph: StateGraph[TriageState, Any, TriageState, TriageState] = StateGraph(TriageState)
    graph.add_node("discover_tools", discover_tools)
    graph.add_node("reason_step", reason_step)
    graph.add_node("execute_tool", execute_tool)
    graph.add_node("await_hitl", await_hitl)
    graph.add_node("finalize_incident", finalize_incident)

    graph.add_edge(START, "discover_tools")
    graph.add_edge("discover_tools", "reason_step")
    graph.add_conditional_edges(
        "reason_step",
        route_after_reason,
        {"execute_tool": "execute_tool", "finalize_incident": "finalize_incident"},
    )
    graph.add_conditional_edges(
        "execute_tool",
        route_after_execute,
        {
            "await_hitl": "await_hitl",
            "reason_step": "reason_step",
            "finalize_incident": "finalize_incident",
        },
    )
    graph.add_conditional_edges(
        "await_hitl",
        route_after_hitl,
        {"execute_tool": "execute_tool", "reason_step": "reason_step"},
    )
    graph.add_edge("finalize_incident", END)

    active_checkpointer: BaseCheckpointSaver[Any] = (
        checkpointer if checkpointer is not None else MemorySaver()
    )
    return graph.compile(checkpointer=active_checkpointer)
