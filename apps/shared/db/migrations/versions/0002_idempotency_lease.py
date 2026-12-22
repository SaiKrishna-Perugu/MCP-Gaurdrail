"""Add lease_expires_at and status+lease index to idempotency_ledger.

Revision ID: 0002_idempotency_lease
Revises: 0001_initial_schema
Create Date: 2026-12-22 00:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from apps.shared.db.types import UTCDateTime

revision: str = "0002_idempotency_lease"
down_revision: str | Sequence[str] | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add nullable lease_expires_at column and indexes for crash-lease recovery."""
    op.add_column(
        "idempotency_ledger",
        sa.Column("lease_expires_at", UTCDateTime(), nullable=True),
    )
    op.create_index(
        "ix_idempotency_ledger_lease_expires_at",
        "idempotency_ledger",
        ["lease_expires_at"],
    )
    op.create_index(
        "ix_idempotency_ledger_status_lease",
        "idempotency_ledger",
        ["status", "lease_expires_at"],
    )


def downgrade() -> None:
    """Drop lease indexes and lease_expires_at column."""
    op.drop_index("ix_idempotency_ledger_status_lease", table_name="idempotency_ledger")
    op.drop_index("ix_idempotency_ledger_lease_expires_at", table_name="idempotency_ledger")
    with op.batch_alter_table("idempotency_ledger") as batch_op:
        batch_op.drop_column("lease_expires_at")
