"""screenshot of a ransomware claim

Revision ID: 3b7c1e5d9a42
Revises: f828a33f9f0d
"""

import sqlalchemy as sa
from alembic import op

revision = "3b7c1e5d9a42"
down_revision = "f828a33f9f0d"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("ransomware_victims", sa.Column("screenshot", sa.Text(), server_default="", nullable=False))


def downgrade() -> None:
    op.drop_column("ransomware_victims", "screenshot")
