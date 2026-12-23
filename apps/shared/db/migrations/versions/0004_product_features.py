"""Add agent_jobs and revoked_tokens tables for durable queue and token revocation.

Revision ID: 0004_product_features
Revises: 0003_security_blockers
Create Date: 2026-12-23 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from apps.shared.db.types import JSONBType, UTCDateTime

revision: str = "0004_product_features"
down_revision: str | Sequence[str] | None = "0003_security_blockers"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create agent_jobs and revoked_tokens tables with constraints and indexes."""
    op.create_table(
        "agent_jobs",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column(
            "incident_id",
            sa.String(length=64),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("job_type", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("thread_id", sa.String(length=128), nullable=False),
        sa.Column(
            "approval_id",
            sa.String(length=64),
            sa.ForeignKey("approvals.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("approval_decision", sa.String(length=16), nullable=True),
        sa.Column("dedupe_key", sa.String(length=128), nullable=True),
        sa.Column("payload_json", JSONBType(), nullable=False),
        sa.Column("result_json", JSONBType(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("claimed_by", sa.String(length=128), nullable=True),
        sa.Column("lease_expires_at", UTCDateTime(), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_attempts", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("available_at", UTCDateTime(), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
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
    )
    op.create_index("ix_agent_jobs_tenant_id", "agent_jobs", ["tenant_id"])
    op.create_index("ix_agent_jobs_incident_id", "agent_jobs", ["incident_id"])
    op.create_index("ix_agent_jobs_thread_id", "agent_jobs", ["thread_id"])
    op.create_index("ix_agent_jobs_approval_id", "agent_jobs", ["approval_id"])
    op.create_index(
        "uq_agent_jobs_tenant_dedupe",
        "agent_jobs",
        ["tenant_id", "dedupe_key"],
        unique=True,
        postgresql_where=sa.text("dedupe_key IS NOT NULL"),
        sqlite_where=sa.text("dedupe_key IS NOT NULL"),
    )
    op.create_index(
        "ix_agent_jobs_claim",
        "agent_jobs",
        ["status", "available_at", "created_at"],
    )
    op.create_index(
        "ix_agent_jobs_status_lease",
        "agent_jobs",
        ["status", "lease_expires_at"],
    )
    op.create_index(
        "ix_agent_jobs_tenant_status",
        "agent_jobs",
        ["tenant_id", "status"],
    )
    op.create_index(
        "ix_agent_jobs_approval_status",
        "agent_jobs",
        ["tenant_id", "approval_id", "status"],
    )

    op.create_table(
        "revoked_tokens",
        sa.Column("jti", sa.String(length=128), primary_key=True),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("revoked_by", sa.String(length=128), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("expires_at", UTCDateTime(), nullable=False),
        sa.Column("revoked_at", UTCDateTime(), nullable=False),
    )
    op.create_index("ix_revoked_tokens_tenant_id", "revoked_tokens", ["tenant_id"])
    op.create_index("ix_revoked_tokens_expires_at", "revoked_tokens", ["expires_at"])


def downgrade() -> None:
    """Drop revoked_tokens and agent_jobs tables and indexes."""
    op.drop_index("ix_revoked_tokens_expires_at", table_name="revoked_tokens")
    op.drop_index("ix_revoked_tokens_tenant_id", table_name="revoked_tokens")
    op.drop_table("revoked_tokens")

    op.drop_index("ix_agent_jobs_approval_status", table_name="agent_jobs")
    op.drop_index("ix_agent_jobs_tenant_status", table_name="agent_jobs")
    op.drop_index("ix_agent_jobs_status_lease", table_name="agent_jobs")
    op.drop_index("ix_agent_jobs_claim", table_name="agent_jobs")
    op.drop_index("uq_agent_jobs_tenant_dedupe", table_name="agent_jobs")
    op.drop_index("ix_agent_jobs_approval_id", table_name="agent_jobs")
    op.drop_index("ix_agent_jobs_thread_id", table_name="agent_jobs")
    op.drop_index("ix_agent_jobs_incident_id", table_name="agent_jobs")
    op.drop_index("ix_agent_jobs_tenant_id", table_name="agent_jobs")
    op.drop_table("agent_jobs")
