"""add ingested_drops single-use manifest ledger

Revision ID: d5f0a1b2c3e4
Revises: c4e9a1b2d3f4
Create Date: 2026-12-30 00:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "d5f0a1b2c3e4"
down_revision: Union[str, Sequence[str], None] = "c4e9a1b2d3f4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create the replay-protection ledger table."""
    op.create_table(
        "ingested_drops",
        sa.Column("signature", sa.String(length=64), nullable=False),
        sa.Column("file_name", sa.String(length=255), nullable=False),
        sa.Column("source", sa.String(length=30), nullable=False),
        sa.Column("nonce", sa.String(length=64), nullable=True),
        sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("signature"),
    )


def downgrade() -> None:
    """Drop the replay-protection ledger table."""
    op.drop_table("ingested_drops")
