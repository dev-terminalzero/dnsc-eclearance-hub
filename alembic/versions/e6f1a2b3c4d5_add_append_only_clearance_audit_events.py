"""add append-only clearance audit events table

Revision ID: e6f1a2b3c4d5
Revises: d5f0a1b2c3e4
Create Date: 2026-12-30 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "e6f1a2b3c4d5"
down_revision: Union[str, Sequence[str], None] = "d5f0a1b2c3e4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create the append-only clearance audit trail table."""
    op.create_table(
        "clearance_audit_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("student_id", sa.String(length=20), nullable=False),
        sa.Column("office", sa.Enum("REGISTRAR", "LIBRARY", "ACCOUNTING", "OSA", name="officetype"), nullable=False),
        sa.Column("old_status", sa.Enum("CLEARED", "PENDING", "HOLD", name="clearancestatus"), nullable=True),
        sa.Column("new_status", sa.Enum("CLEARED", "PENDING", "HOLD", name="clearancestatus"), nullable=False),
        sa.Column("remarks", sa.String(length=255), nullable=True),
        sa.Column("updated_by", sa.String(length=60), nullable=False),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_clearance_audit_events_student_id", "clearance_audit_events", ["student_id"], unique=False)
    op.create_index("ix_clearance_audit_events_changed_at", "clearance_audit_events", ["changed_at"], unique=False)


def downgrade() -> None:
    """Drop the append-only clearance audit trail table."""
    op.drop_index("ix_clearance_audit_events_changed_at", table_name="clearance_audit_events")
    op.drop_index("ix_clearance_audit_events_student_id", table_name="clearance_audit_events")
    op.drop_table("clearance_audit_events")
