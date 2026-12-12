"""Phase 4: risk_evaluations, authentication_transactions, device lifecycle,
correlation ids.

Creates two new tables and adds nullable columns only.

Revision ID: 0004_risk_engine
Revises: 0003_mfa_hardening
Create Date: 2026-12-12
"""
import sqlalchemy as sa
from alembic import op

from helpers import add_column_if_missing, create_index_if_missing, has_column, has_index, has_table

revision = "0004_risk_engine"
down_revision = "0003_mfa_hardening"
branch_labels = None
depends_on = None

TZ = sa.DateTime(timezone=True)


def upgrade():
    if not has_table("risk_evaluations"):
        op.create_table(
            "risk_evaluations",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("correlation_id", sa.String(36), nullable=False),
            sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=True),
            sa.Column("username", sa.String(100)),
            sa.Column("source_ip", sa.String(45)),
            sa.Column("country_code", sa.String(2)),
            sa.Column("device_status", sa.String(20)),
            sa.Column("score", sa.Integer, nullable=False),
            sa.Column("band", sa.String(10), nullable=False),
            sa.Column("factors", sa.JSON, nullable=False),
            sa.Column("reasons", sa.JSON, nullable=False),
            sa.Column("policy_action", sa.String(20), nullable=False),
            sa.Column("required_auth", sa.String(20)),
            sa.Column("allowed_methods", sa.JSON),
            sa.Column("rules_applied", sa.JSON),
            sa.Column("latency_ms", sa.Float),
            sa.Column("created_at", TZ),
        )
    create_index_if_missing("ix_risk_evaluations_correlation_id", "risk_evaluations", ["correlation_id"])
    create_index_if_missing("ix_risk_evaluations_user_id", "risk_evaluations", ["user_id"])
    create_index_if_missing("ix_risk_evaluations_created_at", "risk_evaluations", ["created_at"])

    if not has_table("authentication_transactions"):
        op.create_table(
            "authentication_transactions",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("challenge_digest", sa.String(64), nullable=False, unique=True),
            sa.Column("correlation_id", sa.String(36), nullable=False),
            sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False),
            sa.Column("risk_evaluation_id", sa.Integer, sa.ForeignKey("risk_evaluations.id")),
            sa.Column("required_auth", sa.String(20), nullable=False),
            sa.Column("allowed_methods", sa.JSON, nullable=False),
            sa.Column("status", sa.String(20), nullable=False),
            sa.Column("completed_method", sa.String(30)),
            sa.Column("session_id", sa.Integer, sa.ForeignKey("sessions.id")),
            sa.Column("created_at", TZ),
            sa.Column("expires_at", TZ, nullable=False),
            sa.Column("completed_at", TZ),
        )
    create_index_if_missing("ix_authentication_transactions_correlation_id", "authentication_transactions", ["correlation_id"])
    create_index_if_missing("ix_authentication_transactions_user_id", "authentication_transactions", ["user_id"])

    add_column_if_missing("trusted_devices", sa.Column("revoked_at", TZ, nullable=True))
    add_column_if_missing("trusted_devices", sa.Column("trusted_via", sa.String(30), nullable=True))
    add_column_if_missing("trusted_devices", sa.Column("user_agent", sa.String(120), nullable=True))
    create_index_if_missing("ix_trusted_devices_user_hash", "trusted_devices", ["user_id", "device_identifier_hash"])

    add_column_if_missing("login_attempts", sa.Column("correlation_id", sa.String(36), nullable=True))
    add_column_if_missing("login_attempts", sa.Column("device_status", sa.String(20), nullable=True))
    create_index_if_missing("ix_login_attempts_correlation_id", "login_attempts", ["correlation_id"])

    add_column_if_missing("audit_logs", sa.Column("correlation_id", sa.String(36), nullable=True))
    create_index_if_missing("ix_audit_logs_correlation_id", "audit_logs", ["correlation_id"])


def downgrade():
    for table, index in (("audit_logs", "ix_audit_logs_correlation_id"),
                         ("login_attempts", "ix_login_attempts_correlation_id"),
                         ("trusted_devices", "ix_trusted_devices_user_hash")):
        if has_index(table, index):
            op.drop_index(index, table_name=table)
    for table, col in (("audit_logs", "correlation_id"), ("login_attempts", "device_status"),
                       ("login_attempts", "correlation_id"), ("trusted_devices", "user_agent"),
                       ("trusted_devices", "trusted_via"), ("trusted_devices", "revoked_at")):
        if has_column(table, col):
            op.drop_column(table, col)
    if has_table("authentication_transactions"):
        op.drop_table("authentication_transactions")
    if has_table("risk_evaluations"):
        op.drop_table("risk_evaluations")
