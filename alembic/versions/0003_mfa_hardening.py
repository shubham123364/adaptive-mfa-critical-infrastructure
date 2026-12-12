"""Phase 3: push device binding, push number-matching attempts, factor usage.

Adds nullable / defaulted columns only.

Revision ID: 0003_mfa_hardening
Revises: 0002_session_tracking
Create Date: 2026-12-12
"""
import sqlalchemy as sa
from alembic import op

from helpers import add_column_if_missing, create_index_if_missing, has_column, has_index

revision = "0003_mfa_hardening"
down_revision = "0002_session_tracking"
branch_labels = None
depends_on = None


def upgrade():
    add_column_if_missing("mfa_methods", sa.Column("device_token_digest", sa.String(64), nullable=True))
    add_column_if_missing("mfa_methods", sa.Column("device_name", sa.String(100), nullable=True))
    add_column_if_missing("mfa_methods", sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True))
    create_index_if_missing("uq_mfa_methods_device_token_digest", "mfa_methods", ["device_token_digest"], unique=True)
    add_column_if_missing(
        "push_challenges",
        sa.Column("attempts", sa.Integer, nullable=False, server_default="0"),
    )
    create_index_if_missing("ix_push_challenges_user_status", "push_challenges", ["user_id", "status"])


def downgrade():
    if has_index("push_challenges", "ix_push_challenges_user_status"):
        op.drop_index("ix_push_challenges_user_status", table_name="push_challenges")
    if has_column("push_challenges", "attempts"):
        op.drop_column("push_challenges", "attempts")
    if has_index("mfa_methods", "uq_mfa_methods_device_token_digest"):
        op.drop_index("uq_mfa_methods_device_token_digest", table_name="mfa_methods")
    for col in ("last_used_at", "device_name", "device_token_digest"):
        if has_column("mfa_methods", col):
            op.drop_column("mfa_methods", col)
