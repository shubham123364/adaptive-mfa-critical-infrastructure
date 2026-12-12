"""Phase 5: session device binding and last-seen IP.

Adds nullable columns only. Sessions created before this migration have no
binding and keep working until they expire.

Revision ID: 0005_session_security
Revises: 0004_risk_engine
Create Date: 2026-12-12
"""
import sqlalchemy as sa
from alembic import op

from helpers import add_column_if_missing, has_column

revision = "0005_session_security"
down_revision = "0004_risk_engine"
branch_labels = None
depends_on = None


def upgrade():
    add_column_if_missing("sessions", sa.Column("device_binding", sa.String(64), nullable=True))
    add_column_if_missing("sessions", sa.Column("last_seen_ip", sa.String(45), nullable=True))


def downgrade():
    for column in ("last_seen_ip", "device_binding"):
        if has_column("sessions", column):
            op.drop_column("sessions", column)
