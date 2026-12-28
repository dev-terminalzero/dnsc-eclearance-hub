"""harden session fk index and rejection reason text

Revision ID: 09eaa0086f0c
Revises: f7c162df785d
Create Date: 2026-12-28 03:35:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "09eaa0086f0c"
down_revision: Union[str, Sequence[str], None] = "f7c162df785d"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema (SQLite- and PostgreSQL-compatible)."""
    with op.batch_alter_table("ingestion_rejections") as batch_op:
        batch_op.alter_column(
            "reason",
            existing_type=sa.VARCHAR(length=255),
            type_=sa.Text(),
            existing_nullable=False,
        )

    with op.batch_alter_table("staff_sessions") as batch_op:
        batch_op.create_foreign_key(
            "fk_staff_sessions_username",
            "staff_users",
            ["username"],
            ["username"],
            ondelete="CASCADE",
        )
        batch_op.create_index(
            op.f("ix_staff_sessions_expires_at"), ["expires_at"], unique=False
        )


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table("staff_sessions") as batch_op:
        batch_op.drop_index(op.f("ix_staff_sessions_expires_at"))
        batch_op.drop_constraint("fk_staff_sessions_username", type_="foreignkey")

    with op.batch_alter_table("ingestion_rejections") as batch_op:
        batch_op.alter_column(
            "reason",
            existing_type=sa.Text(),
            type_=sa.VARCHAR(length=255),
            existing_nullable=False,
        )
