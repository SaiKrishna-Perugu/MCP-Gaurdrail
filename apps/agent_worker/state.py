"""State models and LangGraph state schema for the incident triage agent worker."""

from typing import Any, Literal, TypedDict

from pydantic import BaseModel, Field

from apps.shared.contracts import TriageReport


class TokenUsage(BaseModel):
    """LLM token consumption and estimated microUSD cost for a single decision step."""

    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_microusd: int = 0


class PendingAction(BaseModel):
    """Tool invocation proposed by reason_step with a pre-minted idempotency key."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str
    rationale: str = ""
    approval_id: str | None = None


class PendingApproval(BaseModel):
    """HITL approval metadata surfaced when the gateway pauses execution."""

    approval_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str
    risk_level: str = "medium"
    expires_at: str | None = None
    args_hash: str | None = None
    message: str = ""


class ToolObservation(BaseModel):
    """Recorded observation from executing (or rejecting) a single MCP tool action."""

    step: int
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str | None = None
    approval_id: str | None = None
    is_error: bool = False
    error_code: str | None = None
    error_message: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    provenance: dict[str, Any] | None = None


class TriageInput(BaseModel):
    """Caller input payload starting a LangGraph incident triage run."""

    incident_id: str
    tenant_id: str = "default"
    title: str
    description: str
    service: str
    repo: str | None = None
    pr_number: int | None = None
    trace_id: str | None = None
    require_remediation_write: bool = False
    max_steps: int = 8
    max_cost_microusd: int = 500_000
    correlation_id: str | None = None


TriageRunStatus = Literal[
    "completed",
    "awaiting_approval",
    "failed",
    "budget_exceeded",
    "max_steps_reached",
]


class TriageRunResult(BaseModel):
    """Normalized result returned by TriageAgentWorker on pause or completion."""

    thread_id: str
    incident_id: str
    status: TriageRunStatus
    steps_taken: int = 0
    total_prompt_tokens: int = 0
    total_completion_tokens: int = 0
    total_cost_microusd: int = 0
    pending_approval: PendingApproval | None = None
    report: TriageReport | None = None
    tool_history: list[ToolObservation] = Field(default_factory=list)
    error_message: str | None = None


class TriageState(TypedDict, total=False):
    """Checkpointable LangGraph state dictionary for the single-agent triage loop."""

    incident_id: str
    tenant_id: str
    title: str
    description: str
    service: str
    repo: str | None
    pr_number: int | None
    trace_id: str | None
    require_remediation_write: bool
    correlation_id: str | None
    available_tools: list[dict[str, Any]]
    tool_history: list[dict[str, Any]]
    pending_action: dict[str, Any] | None
    pending_approval: dict[str, Any] | None
    hitl_resolution: dict[str, Any] | None
    step_count: int
    max_steps: int
    total_prompt_tokens: int
    total_completion_tokens: int
    total_cost_microusd: int
    max_cost_microusd: int
    report: dict[str, Any] | None
    final_status: str
    error_message: str | None
