"""preserve manual staff holds across authoritative imports

Revision ID: c4e9a1b2d3f4
Revises: 09eaa0086f0c
Create Date: 2026-12-30 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "c4e9a1b2d3f4"
down_revision: Union[str, Sequence[str], None] = "7850ce3b1f3a"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Add the manual_override flag (SQLite- and PostgreSQL-compatible)."""
    with op.batch_alter_table("clearance_records") as batch_op:
        batch_op.add_column(
            sa.Column("manual_override", sa.Boolean(), nullable=False, server_default=sa.false())
        )
        batch_op.alter_column("manual_override", server_default=None)


def downgrade() -> None:
    """Remove the manual_override flag."""
    with op.batch_alter_table("clearance_records") as batch_op:
        batch_op.drop_column("manual_override")
