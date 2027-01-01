"""audit hash chain (ADR-053): each row commits to the one before it

Rows written before this migration keep a NULL hash. They are reported as unchained, not
back-filled: hashing them now would claim an integrity nobody can vouch for.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-31
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("audit") as batch_op:
        batch_op.add_column(sa.Column("hash", sa.String(length=64), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("audit") as batch_op:
        batch_op.drop_column("hash")
