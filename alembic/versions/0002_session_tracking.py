"""Phase 2: session inspection and revocation columns.

Adds nullable columns only; existing session rows keep working.

Revision ID: 0002_session_tracking
Revises: 0001_baseline
Create Date: 2026-12-12
"""
import sqlalchemy as sa
from alembic import op

from helpers import add_column_if_missing, create_index_if_missing, has_column, has_index

revision = "0002_session_tracking"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None

NEW_COLUMNS = (
    ("authentication_method", sa.String(30)),
    ("source_ip", sa.String(45)),
    ("last_seen_at", sa.DateTime(timezone=True)),
    ("revoked_at", sa.DateTime(timezone=True)),
    ("revoked_reason", sa.String(50)),
)


def upgrade():
    for name, type_ in NEW_COLUMNS:
        add_column_if_missing("sessions", sa.Column(name, type_, nullable=True))
    # Session listing filters by user and orders by creation time.
    create_index_if_missing("ix_sessions_user_id_created_at", "sessions", ["user_id", "created_at"])
    create_index_if_missing("ix_login_attempts_user_id_created_at", "login_attempts", ["user_id", "created_at"])


def downgrade():
    if has_index("login_attempts", "ix_login_attempts_user_id_created_at"):
        op.drop_index("ix_login_attempts_user_id_created_at", table_name="login_attempts")
    if has_index("sessions", "ix_sessions_user_id_created_at"):
        op.drop_index("ix_sessions_user_id_created_at", table_name="sessions")
    for name, _ in reversed(NEW_COLUMNS):
        if has_column("sessions", name):
            op.drop_column("sessions", name)
