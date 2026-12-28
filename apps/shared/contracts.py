"""Shared Pydantic v2 domain contracts and typed error definitions."""

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field

MAX_TENANT_ID_LEN = 64
MAX_SUB_LEN = 128
MAX_ROLE_LEN = 64
MAX_JTI_LEN = 128
MAX_EMAIL_LEN = 256
MAX_INCIDENT_ID_LEN = 64
MAX_APPROVAL_ID_LEN = 64
MAX_IDEMPOTENCY_KEY_LEN = 128
MAX_CORRELATION_ID_LEN = 128
MAX_TOOL_NAME_LEN = 128
MAX_SERVICE_LEN = 128
MAX_TITLE_LEN = 256
MAX_DESCRIPTION_LEN = 8192
MAX_REASON_LEN = 1024
MAX_WORKER_ID_LEN = 64
MAX_DEDUPE_KEY_LEN = 128
MAX_THREAD_ID_LEN = 128
MAX_ERROR_MSG_LEN = 2048


class ErrorCode(StrEnum):
    """Canonical machine-readable error codes for mcp-guardrail."""

    UNAUTHORIZED = "UNAUTHORIZED"
    FORBIDDEN = "FORBIDDEN"
    POLICY_DENIED = "POLICY_DENIED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    APPROVAL_NOT_FOUND = "APPROVAL_NOT_FOUND"
    APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
    APPROVAL_ALREADY_CONSUMED = "APPROVAL_ALREADY_CONSUMED"
    APPROVAL_TAMPERED = "APPROVAL_TAMPERED"
    APPROVAL_NOT_APPROVED = "APPROVAL_NOT_APPROVED"
    SELF_APPROVAL_FORBIDDEN = "SELF_APPROVAL_FORBIDDEN"
    IDEMPOTENCY_CONFLICT = "IDEMPOTENCY_CONFLICT"
    IDEMPOTENCY_IN_PROGRESS = "IDEMPOTENCY_IN_PROGRESS"
    IDEMPOTENCY_KEY_REQUIRED = "IDEMPOTENCY_KEY_REQUIRED"
    IDEMPOTENCY_OUTCOME_UNKNOWN = "IDEMPOTENCY_OUTCOME_UNKNOWN"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    RATE_LIMITED = "RATE_LIMITED"
    VALIDATION_ERROR = "VALIDATION_ERROR"
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
    DOWNSTREAM_ERROR = "DOWNSTREAM_ERROR"
    INJECTION_DETECTED = "INJECTION_DETECTED"
    NOT_FOUND = "NOT_FOUND"
    CONFLICT = "CONFLICT"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class ApprovalStatus(StrEnum):
    """Lifecycle states for HITL tool-execution approvals."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    CONSUMED = "consumed"
    EXPIRED = "expired"


class AgentJobStatus(StrEnum):
    """Lifecycle states for durable incident triage/resume jobs."""

    PENDING = "pending"
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    FAILED = "failed"
    DEAD_LETTER = "dead_letter"


class AgentJobType(StrEnum):
    """Supported job types in the durable agent worker queue."""

    TRIAGE = "triage"
    RESUME = "resume"


class GuardrailError(Exception):
    """Typed domain exception surfaced across gateway and repositories."""

    def __init__(
        self,
        code: ErrorCode,
        message: str,
        status_code: int = 400,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.details = details or {}


def validate_bounded_identifier(value: str, max_len: int, field_name: str) -> str:
    """Validate that an identifier string is non-empty, bounded, and free of control chars."""
    if not isinstance(value, str):
        raise GuardrailError(
            ErrorCode.VALIDATION_ERROR,
            f"{field_name} must be a string",
            status_code=400,
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise GuardrailError(
            ErrorCode.VALIDATION_ERROR,
            f"{field_name} must not contain control characters",
            status_code=400,
        )
    cleaned = value.strip()
    if not cleaned:
        raise GuardrailError(
            ErrorCode.VALIDATION_ERROR,
            f"{field_name} must not be empty",
            status_code=400,
        )
    if len(cleaned) > max_len:
        raise GuardrailError(
            ErrorCode.VALIDATION_ERROR,
            f"{field_name} exceeds maximum length ({max_len})",
            status_code=400,
        )
    return cleaned


class Principal(BaseModel):
    """Authenticated caller identity extracted from verified JWT claims."""

    sub: str
    tenant_id: str
    role: str
    roles: list[str] = Field(default_factory=list)
    scopes: list[str] = Field(default_factory=list)
    email: str | None = None
    jti: str | None = None
    correlation_id: str | None = None
    token_exp: datetime | None = None


class PolicyDecision(BaseModel):
    """Deterministic RBAC + argument-constraint evaluation outcome."""

    effect: Literal["allow", "deny"]
    allowed: bool
    rule_id: str
    reason: str
    risk_level: Literal["low", "medium", "high"] = "low"
    requires_hitl: bool = False
    require_idempotency_key: bool = False


class ToolCallAuditRecord(BaseModel):
    """Tamper-evident hash-chained audit event representation."""

    id: str
    seq: int
    tenant_id: str
    event_type: str
    actor_sub: str
    tool_name: str | None = None
    args_hash: str | None = None
    decision: str | None = None
    policy_rule_id: str | None = None
    correlation_id: str
    payload_redacted: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    event_hash: str
    created_at: datetime


class InjectionWarning(BaseModel):
    """Text read during an incident that looked like an attempt to instruct the agent."""

    source: str
    patterns: list[str] = Field(default_factory=list)
    risk_score: float = 0.0


class ApprovalDTO(BaseModel):
    """Human-in-the-loop approval request data transfer object."""

    id: str
    tenant_id: str
    incident_id: str | None = None
    requested_by: str
    tool_name: str
    tool_schema_hash: str
    args_hash: str
    args_redacted: dict[str, Any] = Field(default_factory=dict)
    injection_warnings: list[InjectionWarning] = Field(default_factory=list)
    risk_level: str
    status: str
    approved_by: str | None = None
    reason: str | None = None
    expires_at: datetime
    consumed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class FindingDTO(BaseModel):
    """One check the agent made. The text comes from outside and must be shown as plain text."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    text: str
    truncated: bool = False
    failed: bool = False
    suspicious: bool = False


class ApprovalFindingsDTO(BaseModel):
    """What the agent knew when it asked for an approval."""

    approval_id: str
    incident_title: str | None = None
    incident_description: str | None = None
    service: str | None = None
    severity: str | None = None
    checks: list[FindingDTO] | None = None


class IncidentDTO(BaseModel):
    """Incident lifecycle data transfer object."""

    id: str
    tenant_id: str
    service: str
    severity: str
    title: str
    description: str
    status: str
    created_by: str
    triage_report: dict[str, Any] | None = None
    created_at: datetime
    updated_at: datetime


class AgentJobDTO(BaseModel):
    """Durable agent job data transfer object."""

    id: str
    tenant_id: str
    incident_id: str
    job_type: str
    status: str
    thread_id: str
    approval_id: str | None = None
    approval_decision: str | None = None
    dedupe_key: str | None = None
    payload_json: dict[str, Any] = Field(default_factory=dict)
    result_json: dict[str, Any] | None = None
    error_message: str | None = None
    claimed_by: str | None = None
    lease_expires_at: datetime | None = None
    attempts: int = 0
    max_attempts: int = 3
    available_at: datetime
    created_at: datetime
    updated_at: datetime


class NotificationDTO(BaseModel):
    """A message the worker must send to ServiceNow or by email."""

    id: str
    channel: str
    kind: str
    payload: dict[str, Any]


class AlertIntakeResponse(BaseModel):
    """Response returned by alert intake creating or deduplicating an incident and job."""

    incident: IncidentDTO
    job: AgentJobDTO
    deduplicated: bool


class TriageReport(BaseModel):
    """Structured incident triage output generated by the LangGraph SRE agent."""

    incident_id: str
    summary: str
    root_cause_hypothesis: str
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    recommended_actions: list[dict[str, Any]] = Field(default_factory=list)
    runbook_citations: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
