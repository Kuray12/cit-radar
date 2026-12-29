"""only super admins manage integrations

Revision ID: b1c7e5a90d34
Revises: 9d4f7b2e6c15
"""

from alembic import op

revision = "b1c7e5a90d34"
down_revision = "9d4f7b2e6c15"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("DELETE FROM role_permissions WHERE permission_code IN ('sources.read', 'sources.manage') "
               "AND role_id IN (SELECT id FROM roles WHERE name <> 'super_admin')")  # fmt: skip


def downgrade() -> None:
    op.execute("INSERT INTO role_permissions (role_id, permission_code) SELECT r.id, p.code FROM roles r, permissions p "
               "WHERE (r.name = 'administrator' AND p.code IN ('sources.read', 'sources.manage')) OR (r.name = 'analyst' AND p.code = 'sources.read') "
               "ON CONFLICT DO NOTHING")  # fmt: skip
