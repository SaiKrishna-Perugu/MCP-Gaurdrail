"""SQLAlchemy 2.0 ORM models for mcp-guardrail."""

from datetime import UTC, datetime
from typing import Any

import sqlalchemy as sa
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from apps.shared.db.types import EmbeddingVector, JSONBType, TSVectorType, UTCDateTime


def utc_now() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(UTC)


class Base(DeclarativeBase):
    """Declarative base for all mcp-guardrail ORM models."""


class Incident(Base):
    """Incident lifecycle record."""

    __tablename__ = "incidents"

    id: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    service: Mapped[str] = mapped_column(sa.String(128), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    title: Mapped[str] = mapped_column(sa.String(256), nullable=False)
    description: Mapped[str] = mapped_column(sa.Text, nullable=False)
    status: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="open", index=True)
    created_by: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    triage_report: Mapped[dict[str, Any] | None] = mapped_column(JSONBType, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )


class Approval(Base):
    """Single-use, argument-fingerprinted HITL approval record."""

    __tablename__ = "approvals"
    __table_args__ = (
        sa.CheckConstraint(
            "approved_by IS NULL OR approved_by <> requested_by",
            name="ck_approvals_no_self_approve",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'rejected', 'consumed', 'expired')",
            name="ck_approvals_status",
        ),
    )

    id: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    incident_id: Mapped[str | None] = mapped_column(
        sa.String(64), sa.ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    requested_by: Mapped[str] = mapped_column(sa.String(128), nullable=False, index=True)
    tool_name: Mapped[str] = mapped_column(sa.String(128), nullable=False, index=True)
    tool_schema_hash: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    args_hash: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    args_redacted: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False)
    risk_level: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    status: Mapped[str] = mapped_column(
        sa.String(32), nullable=False, default="pending", index=True
    )
    approved_by: Mapped[str | None] = mapped_column(sa.String(128), nullable=True)
    reason: Mapped[str | None] = mapped_column(sa.Text, nullable=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, index=True)
    consumed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )


class IdempotencyLedger(Base):
    """Idempotency claim, replay, and argument-conflict ledger."""

    __tablename__ = "idempotency_ledger"
    __table_args__ = (
        sa.UniqueConstraint(
            "tenant_id",
            "idempotency_key",
            name="uq_idempotency_tenant_key",
        ),
        sa.CheckConstraint(
            "status IN ('in_progress', 'completed', 'failed', 'unknown')",
            name="ck_idempotency_ledger_status",
        ),
        sa.Index("ix_idempotency_ledger_status_lease", "status", "lease_expires_at"),
    )

    id: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    idempotency_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    actor_sub: Mapped[str | None] = mapped_column(sa.String(128), nullable=True, index=True)
    tool_name: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    args_hash: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    dedupe_marker: Mapped[str | None] = mapped_column(sa.String(96), nullable=True)
    reconcile_attempts: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="in_progress")
    response_payload: Mapped[dict[str, Any] | None] = mapped_column(JSONBType, nullable=True)
    error_payload: Mapped[dict[str, Any] | None] = mapped_column(JSONBType, nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        UTCDateTime, nullable=True, index=True
    )
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )


class AuditChainHead(Base):
    """Per-tenant head pointer serializing hash-chained audit appends."""

    __tablename__ = "audit_chain_heads"

    tenant_id: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    last_seq: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    last_hash: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )


class AuditEvent(Base):
    """Append-only, cryptographically hash-chained audit event."""

    __tablename__ = "audit_events"
    __table_args__ = (sa.UniqueConstraint("tenant_id", "seq", name="uq_audit_events_tenant_seq"),)

    id: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    seq: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    actor_sub: Mapped[str] = mapped_column(sa.String(128), nullable=False, index=True)
    tool_name: Mapped[str | None] = mapped_column(sa.String(128), nullable=True, index=True)
    args_hash: Mapped[str | None] = mapped_column(sa.String(64), nullable=True)
    decision: Mapped[str | None] = mapped_column(sa.String(32), nullable=True)
    policy_rule_id: Mapped[str | None] = mapped_column(sa.String(128), nullable=True)
    correlation_id: Mapped[str] = mapped_column(sa.String(128), nullable=False, index=True)
    payload_redacted: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False)
    prev_hash: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    event_hash: Mapped[str] = mapped_column(sa.String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, index=True
    )


class AuditAnchor(Base):
    """External WORM-anchored audit chain checkpoint for tamper-safe retention."""

    __tablename__ = "audit_anchors"
    __table_args__ = (
        sa.UniqueConstraint(
            "tenant_id",
            "last_seq",
            name="uq_audit_anchors_tenant_last_seq",
        ),
        sa.CheckConstraint("first_seq >= 1", name="ck_audit_anchors_first_seq"),
        sa.CheckConstraint("last_seq >= first_seq", name="ck_audit_anchors_last_seq"),
        sa.CheckConstraint(
            "sink_backend IN ('local_worm', 'gcs_worm', 's3_worm')",
            name="ck_audit_anchors_sink_backend",
        ),
    )

    id: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    first_seq: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    last_seq: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    head_hash: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    previous_anchor_hash: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    anchor_hash: Mapped[str] = mapped_column(sa.String(64), nullable=False, unique=True)
    sink_backend: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    anchor_uri: Mapped[str] = mapped_column(sa.String(512), nullable=False)
    anchored_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, index=True
    )


class RunbookChunk(Base):
    """Indexed runbook knowledge chunk with vector embedding and full-text column."""

    __tablename__ = "runbook_chunks"
    __table_args__ = (
        sa.UniqueConstraint(
            "tenant_id", "doc_id", "chunk_index", name="uq_runbook_chunks_tenant_doc_idx"
        ),
    )

    id: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    doc_id: Mapped[str] = mapped_column(sa.String(128), nullable=False, index=True)
    chunk_index: Mapped[int] = mapped_column(sa.Integer, nullable=False)
    service: Mapped[str] = mapped_column(sa.String(128), nullable=False, index=True)
    title: Mapped[str] = mapped_column(sa.String(256), nullable=False)
    content: Mapped[str] = mapped_column(sa.Text, nullable=False)
    content_tsv: Mapped[str | None] = mapped_column(TSVectorType, nullable=True)
    embedding: Mapped[list[float]] = mapped_column(EmbeddingVector(384), nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )


class BudgetUsage(Base):
    """Per-incident tool call and LLM token/cost budget tracking."""

    __tablename__ = "budget_usage"
    __table_args__ = (
        sa.UniqueConstraint("tenant_id", "incident_id", name="uq_budget_usage_tenant_incident"),
    )

    id: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    incident_id: Mapped[str] = mapped_column(
        sa.String(64), sa.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    tool_calls_count: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    llm_input_tokens: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    llm_output_tokens: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    cost_microusd: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )


class DailyBudgetUsage(Base):
    """Daily per-agent and per-tenant tool call and LLM cost budget tracking."""

    __tablename__ = "daily_budget_usage"
    __table_args__ = (
        sa.UniqueConstraint(
            "tenant_id",
            "scope_type",
            "scope_id",
            "usage_date",
            name="uq_daily_budget_scope_date",
        ),
        sa.CheckConstraint(
            "scope_type IN ('agent', 'tenant')",
            name="ck_daily_budget_scope_type",
        ),
        sa.Index("ix_daily_budget_usage_tenant_date", "tenant_id", "usage_date"),
    )

    id: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    scope_type: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    scope_id: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    usage_date: Mapped[str] = mapped_column(sa.String(10), nullable=False)
    tool_calls_count: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    llm_input_tokens: Mapped[int] = mapped_column(sa.BigInteger, nullable=False, default=0)
    llm_output_tokens: Mapped[int] = mapped_column(sa.BigInteger, nullable=False, default=0)
    cost_microusd: Mapped[int] = mapped_column(sa.BigInteger, nullable=False, default=0)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )


class AgentJob(Base):
    """Durable incident triage and HITL resume job queue record."""

    __tablename__ = "agent_jobs"
    __table_args__ = (
        sa.CheckConstraint("job_type IN ('triage', 'resume')", name="ck_agent_jobs_type"),
        sa.CheckConstraint(
            "status IN ('pending', 'running', 'awaiting_approval', "
            "'completed', 'failed', 'dead_letter')",
            name="ck_agent_jobs_status",
        ),
        sa.CheckConstraint(
            "approval_decision IS NULL OR approval_decision IN ('approved', 'rejected')",
            name="ck_agent_jobs_approval_decision",
        ),
        sa.CheckConstraint("attempts >= 0", name="ck_agent_jobs_attempts"),
        sa.CheckConstraint("max_attempts >= 1", name="ck_agent_jobs_max_attempts"),
        sa.Index(
            "uq_agent_jobs_tenant_dedupe",
            "tenant_id",
            "dedupe_key",
            unique=True,
            postgresql_where=sa.text("dedupe_key IS NOT NULL"),
            sqlite_where=sa.text("dedupe_key IS NOT NULL"),
        ),
        sa.Index("ix_agent_jobs_claim", "status", "available_at", "created_at"),
        sa.Index("ix_agent_jobs_status_lease", "status", "lease_expires_at"),
        sa.Index("ix_agent_jobs_tenant_status", "tenant_id", "status"),
        sa.Index("ix_agent_jobs_approval_status", "tenant_id", "approval_id", "status"),
    )

    id: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    incident_id: Mapped[str] = mapped_column(
        sa.String(64), sa.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    job_type: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    status: Mapped[str] = mapped_column(sa.String(32), nullable=False, default="pending")
    thread_id: Mapped[str] = mapped_column(sa.String(128), nullable=False, index=True)
    approval_id: Mapped[str | None] = mapped_column(
        sa.String(64), sa.ForeignKey("approvals.id", ondelete="SET NULL"), nullable=True, index=True
    )
    approval_decision: Mapped[str | None] = mapped_column(sa.String(16), nullable=True)
    dedupe_key: Mapped[str | None] = mapped_column(sa.String(128), nullable=True)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False)
    result_json: Mapped[dict[str, Any] | None] = mapped_column(JSONBType, nullable=True)
    error_message: Mapped[str | None] = mapped_column(sa.Text, nullable=True)
    claimed_by: Mapped[str | None] = mapped_column(sa.String(128), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    attempts: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=3)
    available_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utc_now, onupdate=utc_now
    )


class Notification(Base):
    """A message waiting to be sent to ServiceNow or by email."""

    __tablename__ = "notifications"
    __table_args__ = (
        sa.UniqueConstraint("tenant_id", "dedupe_key", name="uq_notifications_tenant_dedupe"),
        sa.CheckConstraint(
            "status IN ('pending', 'sending', 'sent', 'failed', 'expired')",
            name="ck_notifications_status",
        ),
        sa.Index("ix_notifications_due", "tenant_id", "status", "available_at"),
    )

    id: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    incident_id: Mapped[str | None] = mapped_column(
        sa.String(64), sa.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=True, index=True
    )
    channel: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    kind: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    dedupe_key: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSONBType, nullable=False)
    status: Mapped[str] = mapped_column(sa.String(16), nullable=False, default="pending")
    attempts: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    claimed_by: Mapped[str | None] = mapped_column(sa.String(128), nullable=True)
    last_error: Mapped[str | None] = mapped_column(sa.Text, nullable=True)
    available_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)


class RevokedToken(Base):
    """Revoked JWT token identifier (jti) for fail-closed access revocation."""

    __tablename__ = "revoked_tokens"

    jti: Mapped[str] = mapped_column(sa.String(128), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(sa.String(64), nullable=False, index=True)
    revoked_by: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    reason: Mapped[str | None] = mapped_column(sa.Text, nullable=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, index=True)
    revoked_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
