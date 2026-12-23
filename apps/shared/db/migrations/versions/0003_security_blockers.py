"""Add security blocker constraints, idempotency reconciliation columns, and daily_budget_usage.

Revision ID: 0003_security_blockers
Revises: 0002_idempotency_lease
Create Date: 2026-12-22 12:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from apps.shared.db.types import UTCDateTime

revision: str = "0003_security_blockers"
down_revision: str | Sequence[str] | None = "0002_idempotency_lease"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add idempotency reconciliation columns, status check constraints, and daily_budget_usage."""
    with op.batch_alter_table("idempotency_ledger") as batch_op:
        batch_op.add_column(sa.Column("actor_sub", sa.String(length=128), nullable=True))
        batch_op.add_column(sa.Column("dedupe_marker", sa.String(length=96), nullable=True))
        batch_op.add_column(
            sa.Column("reconcile_attempts", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.create_check_constraint(
            "ck_idempotency_ledger_status",
            "status IN ('in_progress', 'completed', 'failed', 'unknown')",
        )

    op.create_index(
        "ix_idempotency_ledger_actor_sub",
        "idempotency_ledger",
        ["actor_sub"],
    )

    with op.batch_alter_table("approvals") as batch_op:
        batch_op.create_check_constraint(
            "ck_approvals_status",
            "status IN ('pending', 'approved', 'rejected', 'consumed', 'expired')",
        )

    op.create_table(
        "daily_budget_usage",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("scope_type", sa.String(length=16), nullable=False),
        sa.Column("scope_id", sa.String(length=128), nullable=False),
        sa.Column("usage_date", sa.String(length=10), nullable=False),
        sa.Column("tool_calls_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("llm_input_tokens", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("llm_output_tokens", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("cost_microusd", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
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
    )
    op.create_index("ix_daily_budget_usage_tenant_id", "daily_budget_usage", ["tenant_id"])
    op.create_index(
        "ix_daily_budget_usage_tenant_date",
        "daily_budget_usage",
        ["tenant_id", "usage_date"],
    )


def downgrade() -> None:
    """Drop daily_budget_usage, status check constraints, and idempotency reconciliation columns."""
    op.drop_index("ix_daily_budget_usage_tenant_date", table_name="daily_budget_usage")
    op.drop_index("ix_daily_budget_usage_tenant_id", table_name="daily_budget_usage")
    op.drop_table("daily_budget_usage")

    with op.batch_alter_table("approvals") as batch_op:
        batch_op.drop_constraint("ck_approvals_status", type_="check")

    op.drop_index("ix_idempotency_ledger_actor_sub", table_name="idempotency_ledger")
    with op.batch_alter_table("idempotency_ledger") as batch_op:
        batch_op.drop_constraint("ck_idempotency_ledger_status", type_="check")
        batch_op.drop_column("reconcile_attempts")
        batch_op.drop_column("dedupe_marker")
        batch_op.drop_column("actor_sub")
