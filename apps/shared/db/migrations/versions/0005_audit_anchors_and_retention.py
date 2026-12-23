"""Add audit_anchors table and anchored retention prune guard on audit_events.

Revision ID: 0005_audit_anchors_and_retention
Revises: 0004_product_features
Create Date: 2026-12-23 18:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from apps.shared.db.types import UTCDateTime

revision: str = "0005_audit_anchors_and_retention"
down_revision: str | Sequence[str] | None = "0004_product_features"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create audit_anchors table and update PostgreSQL audit_events mutation trigger."""
    op.create_table(
        "audit_anchors",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("first_seq", sa.Integer(), nullable=False),
        sa.Column("last_seq", sa.Integer(), nullable=False),
        sa.Column("head_hash", sa.String(length=64), nullable=False),
        sa.Column("previous_anchor_hash", sa.String(length=64), nullable=False),
        sa.Column("anchor_hash", sa.String(length=64), nullable=False, unique=True),
        sa.Column("sink_backend", sa.String(length=32), nullable=False),
        sa.Column("anchor_uri", sa.String(length=512), nullable=False),
        sa.Column("anchored_at", UTCDateTime(), nullable=False),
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
    op.create_index("ix_audit_anchors_tenant_id", "audit_anchors", ["tenant_id"])
    op.create_index("ix_audit_anchors_anchored_at", "audit_anchors", ["anchored_at"])

    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            CREATE OR REPLACE FUNCTION prevent_audit_events_mutation()
            RETURNS TRIGGER AS $$
            DECLARE
                allow_prune TEXT;
                max_anchored INTEGER;
            BEGIN
                IF TG_OP = 'UPDATE' THEN
                    RAISE EXCEPTION 'audit_events is append-only; UPDATE is forbidden';
                END IF;

                IF TG_OP = 'DELETE' THEN
                    allow_prune := current_setting('mcp_guardrail.allow_retention_prune', true);
                    IF allow_prune IS DISTINCT FROM 'on' THEN
                        RAISE EXCEPTION
                            'audit_events is append-only; DELETE requires prune context';
                    END IF;

                    SELECT MAX(last_seq)
                      INTO max_anchored
                      FROM audit_anchors
                     WHERE tenant_id = OLD.tenant_id;

                    IF max_anchored IS NULL OR OLD.seq > max_anchored THEN
                        RAISE EXCEPTION
                            'audit_events is append-only; unanchored seq % for tenant %',
                            OLD.seq,
                            OLD.tenant_id;
                    END IF;

                    RETURN OLD;
                END IF;

                RAISE EXCEPTION 'audit_events is append-only; % is forbidden', TG_OP;
            END;
            $$ LANGUAGE plpgsql;
            """
        )


def downgrade() -> None:
    """Restore unconditional audit_events trigger and drop audit_anchors."""
    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            CREATE OR REPLACE FUNCTION prevent_audit_events_mutation()
            RETURNS TRIGGER AS $$
            BEGIN
                RAISE EXCEPTION 'audit_events is append-only; UPDATE and DELETE are forbidden';
            END;
            $$ LANGUAGE plpgsql;
            """
        )

    op.drop_index("ix_audit_anchors_anchored_at", table_name="audit_anchors")
    op.drop_index("ix_audit_anchors_tenant_id", table_name="audit_anchors")
    op.drop_table("audit_anchors")
