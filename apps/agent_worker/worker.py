"""TriageAgentWorker lifecycle manager and CLI runner for the incident triage LangGraph."""

import argparse
import asyncio
import json
import os
import uuid
from typing import Any, Literal, cast

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import MemorySaver
from langgraph.types import Command

from apps.agent_worker.graph import build_triage_graph
from apps.agent_worker.llm_adapter import (
    ResilientLLMRouter,
    build_llm_router_from_settings,
)
from apps.agent_worker.mcp_client import McpGatewayClient, McpToolClient
from apps.agent_worker.state import (
    PendingApproval,
    ToolObservation,
    TriageInput,
    TriageRunResult,
    TriageRunStatus,
    TriageState,
)
from apps.gateway.auth import create_access_token
from apps.shared.config import get_settings
from apps.shared.contracts import TriageReport


def _extract_run_result(
    *,
    thread_id: str,
    raw_output: dict[str, Any],
    snapshot_values: dict[str, Any],
    next_nodes: tuple[str, ...],
) -> TriageRunResult:
    values = snapshot_values if snapshot_values else raw_output
    incident_id = str(values.get("incident_id", "unknown"))
    steps_taken = int(values.get("step_count", 0))
    total_prompt = int(values.get("total_prompt_tokens", 0))
    total_completion = int(values.get("total_completion_tokens", 0))
    total_cost = int(values.get("total_cost_microusd", 0))
    tool_history = [ToolObservation.model_validate(item) for item in values.get("tool_history", [])]

    is_interrupted = bool(raw_output.get("__interrupt__")) or ("await_hitl" in next_nodes)
    raw_pending_approval = values.get("pending_approval")

    if is_interrupted:
        pending_approval = (
            PendingApproval.model_validate(raw_pending_approval)
            if isinstance(raw_pending_approval, dict)
            else None
        )
        return TriageRunResult(
            thread_id=thread_id,
            incident_id=incident_id,
            status="awaiting_approval",
            steps_taken=steps_taken,
            total_prompt_tokens=total_prompt,
            total_completion_tokens=total_completion,
            total_cost_microusd=total_cost,
            pending_approval=pending_approval,
            report=None,
            tool_history=tool_history,
            error_message=values.get("error_message"),
        )

    raw_status = str(values.get("final_status") or "completed")
    valid_statuses: tuple[str, ...] = (
        "completed",
        "awaiting_approval",
        "failed",
        "budget_exceeded",
        "max_steps_reached",
    )
    status: TriageRunStatus = cast(
        TriageRunStatus,
        raw_status if raw_status in valid_statuses else "completed",
    )
    raw_report = values.get("report")
    report = TriageReport.model_validate(raw_report) if isinstance(raw_report, dict) else None

    return TriageRunResult(
        thread_id=thread_id,
        incident_id=incident_id,
        status=status,
        steps_taken=steps_taken,
        total_prompt_tokens=total_prompt,
        total_completion_tokens=total_completion,
        total_cost_microusd=total_cost,
        pending_approval=None,
        report=report,
        tool_history=tool_history,
        error_message=values.get("error_message"),
    )


class TriageAgentWorker:
    """Orchestrates checkpointed single-agent LangGraph triage runs and HITL resumes."""

    def __init__(
        self,
        mcp_client: McpToolClient,
        llm_router: ResilientLLMRouter,
        checkpointer: BaseCheckpointSaver[Any] | None = None,
    ) -> None:
        self._mcp_client = mcp_client
        self._llm_router = llm_router
        self.checkpointer: BaseCheckpointSaver[Any] = (
            checkpointer if checkpointer is not None else MemorySaver()
        )
        self.graph = build_triage_graph(
            mcp_client=mcp_client,
            llm_router=llm_router,
            checkpointer=self.checkpointer,
        )

    async def start_triage(
        self,
        triage_input: TriageInput,
        thread_id: str | None = None,
    ) -> TriageRunResult:
        """Start a new checkpointed incident triage run."""
        resolved_thread_id = (
            thread_id or f"triage-{triage_input.incident_id}-{uuid.uuid4().hex[:8]}"
        )
        initial_state: TriageState = {
            "incident_id": triage_input.incident_id,
            "tenant_id": triage_input.tenant_id,
            "title": triage_input.title,
            "description": triage_input.description,
            "service": triage_input.service,
            "repo": triage_input.repo,
            "pr_number": triage_input.pr_number,
            "trace_id": triage_input.trace_id,
            "require_remediation_write": triage_input.require_remediation_write,
            "correlation_id": triage_input.correlation_id or f"cid_{uuid.uuid4().hex[:12]}",
            "tool_history": [],
            "step_count": 0,
            "max_steps": triage_input.max_steps,
            "total_prompt_tokens": 0,
            "total_completion_tokens": 0,
            "total_cost_microusd": 0,
            "max_cost_microusd": triage_input.max_cost_microusd,
        }
        config: Any = {"configurable": {"thread_id": resolved_thread_id}}
        raw_output = cast(dict[str, Any], await self.graph.ainvoke(initial_state, config=config))
        snapshot = await self.graph.aget_state(config)
        return _extract_run_result(
            thread_id=resolved_thread_id,
            raw_output=raw_output,
            snapshot_values=dict(snapshot.values or {}),
            next_nodes=tuple(snapshot.next),
        )

    async def resume_hitl(
        self,
        thread_id: str,
        decision: Literal["approved", "rejected"],
        approval_id: str | None = None,
        reason: str = "",
    ) -> TriageRunResult:
        """Resume an interrupted triage thread after a human HITL approval or rejection."""
        config: Any = {"configurable": {"thread_id": thread_id}}
        resume_payload: dict[str, Any] = {
            "decision": decision,
            "approval_id": approval_id,
            "reason": reason,
        }
        raw_output = cast(
            dict[str, Any],
            await self.graph.ainvoke(Command(resume=resume_payload), config=config),
        )
        snapshot = await self.graph.aget_state(config)
        return _extract_run_result(
            thread_id=thread_id,
            raw_output=raw_output,
            snapshot_values=dict(snapshot.values or {}),
            next_nodes=tuple(snapshot.next),
        )


async def _run_cli(args: argparse.Namespace) -> None:
    settings = get_settings()
    token = os.getenv("AGENT_JWT_TOKEN")
    if not token:
        secret = settings.require_jwt_secret()
        token = create_access_token(
            sub="triage-agent-cli",
            tenant_id=args.tenant_id,
            roles=[args.role],
            secret=secret,
            algorithm=settings.JWT_ALGORITHM,
            issuer=settings.JWT_ISSUER,
            audience=settings.JWT_AUDIENCE,
        )

    mcp_client = McpGatewayClient(gateway_url=args.gateway_url, jwt_token=token)
    llm_router = build_llm_router_from_settings(settings)
    worker = TriageAgentWorker(mcp_client=mcp_client, llm_router=llm_router)
    triage_input = TriageInput(
        incident_id=args.incident_id,
        tenant_id=args.tenant_id,
        title=args.title,
        description=args.description,
        service=args.service,
        repo=args.repo,
        pr_number=args.pr_number,
        trace_id=args.trace_id,
        require_remediation_write=args.require_write,
        max_steps=args.max_steps,
    )
    result = await worker.start_triage(triage_input)
    print(json.dumps(result.model_dump(), indent=2, default=str))


def main() -> None:
    """CLI entrypoint for running a single incident triage against a live Gateway."""
    parser = argparse.ArgumentParser(description="Run MCP-Guardrail LangGraph triage worker")
    parser.add_argument("--gateway-url", default=os.getenv("GATEWAY_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--incident-id", default=f"inc-{uuid.uuid4().hex[:8]}")
    parser.add_argument("--tenant-id", default="default")
    parser.add_argument("--role", default="triage_agent")
    parser.add_argument("--service", default="payments-api")
    parser.add_argument("--title", default="QueuePool saturation on capture")
    parser.add_argument("--description", default="HTTP 500 spikes following PR #42")
    parser.add_argument("--repo", default="acme/payments-api")
    parser.add_argument("--pr-number", type=int, default=42)
    parser.add_argument("--trace-id", default="tr-pay-9001")
    parser.add_argument("--require-write", action="store_true")
    parser.add_argument("--max-steps", type=int, default=8)
    parsed = parser.parse_args()
    asyncio.run(_run_cli(parsed))


if __name__ == "__main__":
    main()
