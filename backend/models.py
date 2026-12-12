
from datetime import datetime, timezone

from sqlalchemy import (
    Index,
    Column,
    Integer,
    BigInteger,
    String,
    Boolean,
    DateTime,
    ForeignKey,
    Text,
    JSON,
    Float,
)
from sqlalchemy.orm import relationship

from backend.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(50), default="employee")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class MFAMethod(Base):
    __tablename__ = "mfa_methods"
    __table_args__ = (
        Index("uq_mfa_methods_device_token_digest", "device_token_digest", unique=True),
    )

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)

    method_type = Column(String(30), nullable=False)
    secret_encrypted = Column(Text, nullable=True)

    # TOTP replay protection
    last_used_step = Column(BigInteger, nullable=True)

    # WebAuthn / Passkey fields
    credential_id = Column(Text, nullable=True, unique=True)
    public_key = Column(Text, nullable=True)
    sign_count = Column(BigInteger, default=0)
    credential_transports = Column(JSON, nullable=True)

    # Push simulator device binding (Phase 3). SHA-256 of the device token
    # issued once at push enrollment; the raw token is never stored.
    device_token_digest = Column(String(64), nullable=True)
    device_name = Column(String(100), nullable=True)
    last_used_at = Column(DateTime(timezone=True), nullable=True)

    is_enabled = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)

    user = relationship("User")


class TrustedDevice(Base):
    __tablename__ = "trusted_devices"
    __table_args__ = (
        Index("ix_trusted_devices_user_hash", "user_id", "device_identifier_hash"),
    )

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)

    device_identifier_hash = Column(String(255), nullable=False)
    device_name = Column(String(255), nullable=True)

    is_trusted = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)
    last_seen_at = Column(DateTime(timezone=True), nullable=True)

    # Phase 4: device trust lifecycle.
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    trusted_via = Column(String(30), nullable=True)   # factor that established trust
    user_agent = Column(String(120), nullable=True)   # truncated, for the owner's device list

    user = relationship("User")


class LoginAttempt(Base):
    __tablename__ = "login_attempts"
    __table_args__ = (
        Index("ix_login_attempts_user_id_created_at", "user_id", "created_at"),
    )

    id = Column(Integer, primary_key=True, index=True)

    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    username = Column(String(100), nullable=True)

    # Network information
    source_ip = Column(String(45), nullable=True)

    # Geographic information
    country_code = Column(String(2), nullable=True)
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)

    # Adaptive risk assessment
    risk_score = Column(Integer, default=0)
    risk_level = Column(String(20), default="LOW")

    # Authentication details
    decision = Column(String(30), nullable=False)
    authentication_method = Column(String(30), nullable=True)

    # Login outcome
    success = Column(Boolean, default=False)

    # Phase 4: link to the risk evaluation and device state.
    correlation_id = Column(String(36), nullable=True, index=True)
    device_status = Column(String(20), nullable=True)

    created_at = Column(DateTime(timezone=True), default=utc_now)

    user = relationship("User")


class UserSession(Base):
    __tablename__ = "sessions"
    __table_args__ = (
        Index("ix_sessions_user_id_created_at", "user_id", "created_at"),
    )

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)

    token_digest = Column(String(64), unique=True, nullable=False, index=True)
    device_id = Column(Integer, ForeignKey("trusted_devices.id"), nullable=True)

    expires_at = Column(DateTime(timezone=True), nullable=False)
    is_revoked = Column(Boolean, default=False)

    created_at = Column(DateTime(timezone=True), default=utc_now)

    # Phase 2: session inspection and revocation evidence.
    authentication_method = Column(String(30), nullable=True)
    source_ip = Column(String(45), nullable=True)
    last_seen_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revoked_reason = Column(String(50), nullable=True)

    # Phase 5: the session is bound to the browser's device identifier
    # (SHA-256 of the adaptive_mfa_device cookie) and tracks the last IP.
    device_binding = Column(String(64), nullable=True)
    last_seen_ip = Column(String(45), nullable=True)

    user = relationship("User")
    device = relationship("TrustedDevice")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(
        Integer,
        primary_key=True,
        index=True
    )

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=True
    )

    event_type = Column(
        String(100),
        nullable=False
    )

    description = Column(
        Text,
        nullable=True
    )

    source_ip = Column(
        String(45),
        nullable=True
    )

    severity = Column(
        String(20),
        nullable=True
    )

    details = Column(
        "event_metadata",
        JSON,
        nullable=True
    )

    # Phase 4: ties all events of one login transaction together.
    correlation_id = Column(
        String(36),
        nullable=True,
        index=True
    )

    created_at = Column(
        DateTime(timezone=True),
        default=utc_now
    )

    user = relationship("User")


class PushChallenge(Base):
    __tablename__ = "push_challenges"
    __table_args__ = (
        Index("ix_push_challenges_user_status", "user_id", "status"),
    )

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)

    challenge_id = Column(String(255), unique=True, nullable=False, index=True)

    # Link to the original Redis login challenge
    login_challenge_id = Column(
        String(255),
        nullable=True,
        index=True
    )

    number_code = Column(String(6), nullable=False)

    # pending | approved | denied | expired | cancelled | completed
    status = Column(String(20), default="pending")

    # Wrong number-matching entries for this challenge (locks at 3).
    attempts = Column(Integer, default=0, nullable=False, server_default="0")

    source_ip = Column(String(45), nullable=True)

    created_at = Column(DateTime(timezone=True), default=utc_now)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    responded_at = Column(DateTime(timezone=True), nullable=True)

    user = relationship("User")


class RiskEvaluation(Base):
    """One row per risk evaluation: inputs summary, factor scores, decision."""

    __tablename__ = "risk_evaluations"

    id = Column(Integer, primary_key=True)
    correlation_id = Column(String(36), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    username = Column(String(100), nullable=True)

    source_ip = Column(String(45), nullable=True)
    country_code = Column(String(2), nullable=True)
    device_status = Column(String(20), nullable=True)

    score = Column(Integer, nullable=False)
    band = Column(String(10), nullable=False)
    factors = Column(JSON, nullable=False)          # list of FactorResult dicts
    reasons = Column(JSON, nullable=False)

    policy_action = Column(String(20), nullable=False)   # ALLOW | STEP_UP | DENY
    required_auth = Column(String(20), nullable=True)    # PASSWORD | MFA | STRONG_MFA
    allowed_methods = Column(JSON, nullable=True)
    rules_applied = Column(JSON, nullable=True)

    latency_ms = Column(Float, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, index=True)

    user = relationship("User")


class AuthenticationTransaction(Base):
    """
    Durable record of a login transaction (the live state is in Redis).

    challenge_digest is the SHA-256 of the Redis login challenge id, so the
    bearer handle itself is never stored in PostgreSQL.
    """

    __tablename__ = "authentication_transactions"

    id = Column(Integer, primary_key=True)
    challenge_digest = Column(String(64), nullable=False, unique=True)
    correlation_id = Column(String(36), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    risk_evaluation_id = Column(Integer, ForeignKey("risk_evaluations.id"), nullable=True)

    required_auth = Column(String(20), nullable=False)
    allowed_methods = Column(JSON, nullable=False)

    # pending | completed | expired | failed
    status = Column(String(20), nullable=False, default="pending")
    completed_method = Column(String(30), nullable=True)
    session_id = Column(Integer, ForeignKey("sessions.id"), nullable=True)

    created_at = Column(DateTime(timezone=True), default=utc_now)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    user = relationship("User")
    risk_evaluation = relationship("RiskEvaluation")
