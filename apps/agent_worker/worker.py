"""TriageAgentWorker lifecycle manager and CLI runner for the incident triage LangGraph."""

import argparse
import asyncio
import json
import os
import sys
import uuid
from collections.abc import Awaitable, Callable, Sequence
from typing import Any, Literal, cast

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import MemorySaver
from langgraph.types import Command

from apps.agent_worker.auth import AgentTokenProvider
from apps.agent_worker.checkpointer import open_checkpointer
from apps.agent_worker.graph import (
    DEFAULT_OUTCOME_RETRY_DELAYS,
    WriteOutcomeUnknownError,
    build_triage_graph,
)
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
from apps.shared.config import GatewaySettings, get_settings
from apps.shared.contracts import TriageReport
from apps.shared.telemetry import configure_tracing, shutdown_tracing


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
        *,
        outcome_retry_delays: Sequence[float] = DEFAULT_OUTCOME_RETRY_DELAYS,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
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
            outcome_retry_delays=outcome_retry_delays,
            sleep=sleep,
        )

    async def _run(self, graph_input: Any, thread_id: str) -> TriageRunResult:
        """Drive the graph to its next pause or end and normalize the persisted state."""
        config: Any = {"configurable": {"thread_id": thread_id}}
        unknown_outcome: str | None = None
        raw_output: dict[str, Any] = {}
        try:
            # Persist each step before the next one starts, so that a crash during a write
            # always leaves its idempotency key in the checkpoint.
            raw_output = cast(
                dict[str, Any],
                await self.graph.ainvoke(graph_input, config=config, durability="sync"),
            )
        except WriteOutcomeUnknownError as exc:
            unknown_outcome = str(exc)
        result = await self._current_result(thread_id, raw_output)
        if unknown_outcome is not None:
            return result.model_copy(update={"status": "failed", "error_message": unknown_outcome})
        return result

    async def _current_result(
        self, thread_id: str, raw_output: dict[str, Any] | None = None
    ) -> TriageRunResult:
        config: Any = {"configurable": {"thread_id": thread_id}}
        snapshot = await self.graph.aget_state(config)
        return _extract_run_result(
            thread_id=thread_id,
            raw_output=raw_output or {},
            snapshot_values=dict(snapshot.values or {}),
            next_nodes=tuple(snapshot.next),
        )

    async def start_triage(
        self,
        triage_input: TriageInput,
        thread_id: str | None = None,
    ) -> TriageRunResult:
        """Start a checkpointed triage run, or continue the thread's unfinished one.

        A retried job reuses its thread_id. Continuing from the checkpoint keeps completed
        writes in the history and in-flight writes on their original idempotency key.
        """
        resolved_thread_id = (
            thread_id or f"triage-{triage_input.incident_id}-{uuid.uuid4().hex[:8]}"
        )
        snapshot = await self.graph.aget_state(
            cast(Any, {"configurable": {"thread_id": resolved_thread_id}})
        )
        if snapshot.next:
            return await self._run(None, resolved_thread_id)
        if snapshot.values and snapshot.values.get("final_status") == "failed":
            return await self._run(
                {"final_status": "", "error_message": None, "report": None}, resolved_thread_id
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
        return await self._run(initial_state, resolved_thread_id)

    async def resume_hitl(
        self,
        thread_id: str,
        decision: Literal["approved", "rejected"],
        approval_id: str | None = None,
        reason: str = "",
    ) -> TriageRunResult:
        """Resume an interrupted triage thread after a human HITL approval or rejection."""
        config: Any = {"configurable": {"thread_id": thread_id}}
        snapshot = await self.graph.aget_state(config)
        if not snapshot.values and not snapshot.next:
            raise ValueError(f"No persisted checkpoint found for thread_id={thread_id!r}")
        if "await_hitl" not in snapshot.next:
            # A retried resume: the decision was already applied. Continue or report the run.
            if snapshot.next:
                return await self._run(None, thread_id)
            if snapshot.values.get("final_status") == "failed":
                return await self._run(
                    {"final_status": "", "error_message": None, "report": None}, thread_id
                )
            return await self._current_result(thread_id)
        pending_approval = snapshot.values.get("pending_approval") or {}
        pending_id = pending_approval.get("approval_id")
        if approval_id and pending_id and approval_id != pending_id:
            # The thread has moved on to a later approval; never apply this decision to it.
            return await self._current_result(thread_id)
        resume_payload: dict[str, Any] = {
            "decision": decision,
            "approval_id": approval_id,
            "reason": reason,
        }
        return await self._run(Command(resume=resume_payload), thread_id)


def _validate_cli_args(args: argparse.Namespace, settings: GatewaySettings) -> None:
    """Validate CLI flag combinations before executing or resuming a triage run."""
    effective_backend = (args.checkpoint_backend or settings.CHECKPOINT_BACKEND).strip().lower()
    if args.resume:
        if effective_backend == "memory":
            raise ValueError(
                "--resume requires a persistent checkpoint backend ('sqlite' or 'postgres'), "
                "not 'memory'"
            )
        if not args.thread_id or not str(args.thread_id).strip():
            raise ValueError("--resume requires --thread-id")
        if not args.decision:
            raise ValueError("--resume requires --decision ('approved' or 'rejected')")
        if args.decision == "approved" and (
            not args.approval_id or not str(args.approval_id).strip()
        ):
            raise ValueError("--resume with --decision approved requires --approval-id")


def _build_worker_token_provider(
    settings: GatewaySettings,
    *,
    gateway_url: str,
    tenant_id: str,
    role: str,
) -> AgentTokenProvider:
    return AgentTokenProvider.from_settings(
        settings,
        gateway_url=gateway_url,
        tenant_id=tenant_id,
        role=role,
    )


async def _run_cli(args: argparse.Namespace) -> None:
    settings = get_settings()
    _validate_cli_args(args, settings)
    tracing_enabled = bool(
        settings.OTEL_EXPORTER_OTLP_ENDPOINT and settings.OTEL_EXPORTER_OTLP_ENDPOINT.strip()
    )
    if tracing_enabled:
        configure_tracing(
            service_name=os.getenv("OTEL_SERVICE_NAME", "mcp-guardrail-agent-worker"),
            otlp_endpoint=settings.OTEL_EXPORTER_OTLP_ENDPOINT,
        )
    try:
        token_provider = _build_worker_token_provider(
            settings,
            gateway_url=args.gateway_url,
            tenant_id=args.tenant_id,
            role=args.role,
        )

        mcp_client = McpGatewayClient(gateway_url=args.gateway_url, token_provider=token_provider)
        llm_router = build_llm_router_from_settings(settings)

        async with open_checkpointer(
            settings,
            backend=args.checkpoint_backend,
            postgres_url=args.checkpoint_database_url,
            sqlite_path=args.checkpoint_sqlite_path,
        ) as checkpointer:
            worker = TriageAgentWorker(
                mcp_client=mcp_client,
                llm_router=llm_router,
                checkpointer=checkpointer,
            )
            if args.resume:
                decision = cast(Literal["approved", "rejected"], args.decision)
                result = await worker.resume_hitl(
                    thread_id=str(args.thread_id),
                    decision=decision,
                    approval_id=args.approval_id,
                    reason=args.reason,
                )
            else:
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
                result = await worker.start_triage(triage_input, thread_id=args.thread_id)
        print(json.dumps(result.model_dump(), indent=2, default=str))
    finally:
        if tracing_enabled:
            shutdown_tracing()


async def _run_serve(args: argparse.Namespace) -> None:
    from apps.agent_worker.connectors import Connectors
    from apps.agent_worker.daemon import AgentWorkerDaemon

    settings = get_settings()
    effective_backend = (args.checkpoint_backend or settings.CHECKPOINT_BACKEND).strip().lower()
    if settings.ENVIRONMENT.strip().lower() == "production" and effective_backend == "memory":
        raise ValueError(
            "Worker daemon cannot use CHECKPOINT_BACKEND='memory' in production; "
            "configure 'sqlite' or 'postgres'"
        )

    tracing_enabled = bool(
        settings.OTEL_EXPORTER_OTLP_ENDPOINT and settings.OTEL_EXPORTER_OTLP_ENDPOINT.strip()
    )
    if tracing_enabled:
        configure_tracing(
            service_name=os.getenv("OTEL_SERVICE_NAME", "mcp-guardrail-agent-worker"),
            otlp_endpoint=settings.OTEL_EXPORTER_OTLP_ENDPOINT,
        )
    try:
        token_provider = _build_worker_token_provider(
            settings,
            gateway_url=args.gateway_url,
            tenant_id=args.tenant_id,
            role=args.role,
        )
        mcp_client = McpGatewayClient(gateway_url=args.gateway_url, token_provider=token_provider)
        llm_router = build_llm_router_from_settings(settings)
        worker_id = args.worker_id or f"wrk-{uuid.uuid4().hex[:12]}"
        connectors = Connectors.from_settings(settings, mcp_client, worker_id=worker_id)
        lease_seconds = (
            args.lease_seconds
            if args.lease_seconds is not None
            else settings.JOB_DEFAULT_LEASE_SECONDS
        )
        async with open_checkpointer(
            settings,
            backend=args.checkpoint_backend,
            postgres_url=args.checkpoint_database_url,
            sqlite_path=args.checkpoint_sqlite_path,
        ) as checkpointer:
            worker = TriageAgentWorker(
                mcp_client=mcp_client,
                llm_router=llm_router,
                checkpointer=checkpointer,
            )
            daemon = AgentWorkerDaemon(
                worker=worker,
                mcp_client=mcp_client,
                worker_id=worker_id,
                connectors=connectors,
                poll_interval_seconds=args.poll_interval,
                lease_seconds=lease_seconds,
                drain_timeout_seconds=args.drain_timeout,
                max_idle_seconds=args.max_idle_seconds,
                environment=settings.ENVIRONMENT,
                checkpoint_backend=effective_backend,
            )
            await daemon.run_forever()
    finally:
        if tracing_enabled:
            shutdown_tracing()


def _build_serve_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m apps.agent_worker.worker serve",
        description="Run MCP-Guardrail durable agent worker daemon",
    )
    parser.add_argument("--gateway-url", default=os.getenv("GATEWAY_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--poll-interval", type=float, default=2.0)
    parser.add_argument("--lease-seconds", type=int, default=None)
    parser.add_argument("--drain-timeout", type=float, default=30.0)
    parser.add_argument("--max-idle-seconds", type=float, default=None)
    parser.add_argument("--worker-id", default=None)
    parser.add_argument("--tenant-id", default="default")
    parser.add_argument("--role", default="triage_agent")
    parser.add_argument(
        "--checkpoint-backend",
        choices=["memory", "sqlite", "postgres"],
        default=None,
    )
    parser.add_argument("--checkpoint-database-url", default=None)
    parser.add_argument("--checkpoint-sqlite-path", default=None)
    return parser


def main() -> None:
    """CLI entrypoint for running or resuming a checkpointed incident triage run."""
    if len(sys.argv) > 1 and sys.argv[1] == "serve":
        serve_parser = _build_serve_parser()
        serve_args = serve_parser.parse_args(sys.argv[2:])
        settings = get_settings()
        effective_backend = (
            (serve_args.checkpoint_backend or settings.CHECKPOINT_BACKEND).strip().lower()
        )
        if settings.ENVIRONMENT.strip().lower() == "production" and effective_backend == "memory":
            serve_parser.error(
                "Worker daemon cannot use CHECKPOINT_BACKEND='memory' in production; "
                "configure 'sqlite' or 'postgres'"
            )
        if sys.platform == "win32":
            asyncio.run(_run_serve(serve_args), loop_factory=asyncio.SelectorEventLoop)
        else:
            asyncio.run(_run_serve(serve_args))
        return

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
    parser.add_argument(
        "--checkpoint-backend",
        choices=["memory", "sqlite", "postgres"],
        default=None,
        help="Checkpointer backend (defaults to CHECKPOINT_BACKEND setting).",
    )
    parser.add_argument(
        "--checkpoint-database-url",
        default=None,
        help="PostgreSQL connection URL for checkpoint persistence.",
    )
    parser.add_argument(
        "--checkpoint-sqlite-path",
        default=None,
        help="SQLite file path for checkpoint persistence.",
    )
    parser.add_argument(
        "--thread-id",
        default=None,
        help="LangGraph thread_id to start or resume.",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Resume an interrupted HITL thread from persisted checkpoint state.",
    )
    parser.add_argument(
        "--decision",
        choices=["approved", "rejected"],
        default=None,
        help="Human HITL decision when resuming an interrupted thread.",
    )
    parser.add_argument(
        "--approval-id",
        default=None,
        help="Single-use approval_id granted by Gateway Control Plane (required when approved).",
    )
    parser.add_argument(
        "--reason",
        default="",
        help="Optional reviewer rationale when resuming an HITL thread.",
    )
    parsed = parser.parse_args()
    try:
        _validate_cli_args(parsed, get_settings())
    except ValueError as exc:
        parser.error(str(exc))

    if sys.platform == "win32":
        asyncio.run(_run_cli(parsed), loop_factory=asyncio.SelectorEventLoop)
    else:
        asyncio.run(_run_cli(parsed))


if __name__ == "__main__":
    main()
