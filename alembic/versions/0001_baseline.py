"""Baseline: the schema as uploaded for the Phase 1 audit.

Creates any of the seven original tables that do not exist yet, and adds
original columns that a hand-altered database may be missing
(e.g. mfa_methods.last_used_step, push_challenges.login_challenge_id).
Existing tables and data are left untouched.

Revision ID: 0001_baseline
Revises:
Create Date: 2026-12-12
"""
import sqlalchemy as sa
from alembic import op

from helpers import has_table, add_column_if_missing, create_index_if_missing

revision = "0001_baseline"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    tz = sa.DateTime(timezone=True)

    if not has_table("users"):
        op.create_table(
            "users",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("username", sa.String(100), nullable=False),
            sa.Column("email", sa.String(255), unique=True),
            sa.Column("password_hash", sa.String(255), nullable=False),
            sa.Column("role", sa.String(50)),
            sa.Column("is_active", sa.Boolean),
            sa.Column("created_at", tz),
        )
    create_index_if_missing("ix_users_id", "users", ["id"])
    create_index_if_missing("ix_users_username", "users", ["username"], unique=True)

    if not has_table("mfa_methods"):
        op.create_table(
            "mfa_methods",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False),
            sa.Column("method_type", sa.String(30), nullable=False),
            sa.Column("secret_encrypted", sa.Text),
            sa.Column("is_enabled", sa.Boolean),
            sa.Column("created_at", tz),
        )
    for col in (
        sa.Column("last_used_step", sa.BigInteger),
        sa.Column("credential_id", sa.Text, unique=True),
        sa.Column("public_key", sa.Text),
        sa.Column("sign_count", sa.BigInteger),
        sa.Column("credential_transports", sa.JSON),
    ):
        add_column_if_missing("mfa_methods", col)
    create_index_if_missing("ix_mfa_methods_id", "mfa_methods", ["id"])

    if not has_table("trusted_devices"):
        op.create_table(
            "trusted_devices",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False),
            sa.Column("device_identifier_hash", sa.String(255), nullable=False),
            sa.Column("device_name", sa.String(255)),
            sa.Column("is_trusted", sa.Boolean),
            sa.Column("created_at", tz),
            sa.Column("last_seen_at", tz),
        )
    create_index_if_missing("ix_trusted_devices_id", "trusted_devices", ["id"])

    if not has_table("login_attempts"):
        op.create_table(
            "login_attempts",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id")),
            sa.Column("username", sa.String(100)),
            sa.Column("source_ip", sa.String(45)),
            sa.Column("risk_score", sa.Integer),
            sa.Column("risk_level", sa.String(20)),
            sa.Column("decision", sa.String(30), nullable=False),
            sa.Column("authentication_method", sa.String(30)),
            sa.Column("success", sa.Boolean),
            sa.Column("created_at", tz),
        )
    for col in (
        sa.Column("country_code", sa.String(2)),
        sa.Column("latitude", sa.Float),
        sa.Column("longitude", sa.Float),
    ):
        add_column_if_missing("login_attempts", col)
    create_index_if_missing("ix_login_attempts_id", "login_attempts", ["id"])

    if not has_table("sessions"):
        op.create_table(
            "sessions",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False),
            sa.Column("token_digest", sa.String(64), nullable=False),
            sa.Column("device_id", sa.Integer, sa.ForeignKey("trusted_devices.id")),
            sa.Column("expires_at", tz, nullable=False),
            sa.Column("is_revoked", sa.Boolean),
            sa.Column("created_at", tz),
        )
    create_index_if_missing("ix_sessions_id", "sessions", ["id"])
    create_index_if_missing("ix_sessions_token_digest", "sessions", ["token_digest"], unique=True)

    if not has_table("audit_logs"):
        op.create_table(
            "audit_logs",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id")),
            sa.Column("event_type", sa.String(100), nullable=False),
            sa.Column("description", sa.Text),
            sa.Column("source_ip", sa.String(45)),
            sa.Column("severity", sa.String(20)),
            sa.Column("event_metadata", sa.JSON),
            sa.Column("created_at", tz),
        )
    for col in (
        sa.Column("description", sa.Text),
        sa.Column("severity", sa.String(20)),
        sa.Column("event_metadata", sa.JSON),
    ):
        add_column_if_missing("audit_logs", col)
    create_index_if_missing("ix_audit_logs_id", "audit_logs", ["id"])

    if not has_table("push_challenges"):
        op.create_table(
            "push_challenges",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False),
            sa.Column("challenge_id", sa.String(255), nullable=False),
            sa.Column("number_code", sa.String(6), nullable=False),
            sa.Column("status", sa.String(20)),
            sa.Column("source_ip", sa.String(45)),
            sa.Column("created_at", tz),
            sa.Column("expires_at", tz, nullable=False),
            sa.Column("responded_at", tz),
        )
    add_column_if_missing("push_challenges", sa.Column("login_challenge_id", sa.String(255)))
    create_index_if_missing("ix_push_challenges_id", "push_challenges", ["id"])
    create_index_if_missing("ix_push_challenges_challenge_id", "push_challenges", ["challenge_id"], unique=True)
    create_index_if_missing("ix_push_challenges_login_challenge_id", "push_challenges", ["login_challenge_id"])


def downgrade():
    # The baseline represents data that existed before migrations were
    # introduced. Downgrading it would destroy that data, so it is a no-op.
    pass
