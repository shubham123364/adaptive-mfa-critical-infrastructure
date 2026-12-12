"""
Session management service.

- Session tokens are 256-bit random values (secrets.token_urlsafe(32)).
- Only the SHA-256 digest of a token is stored in PostgreSQL.
- The raw token travels only in an HttpOnly, SameSite=Lax cookie.
- A session is created only by issue_authenticated_session(), which callers
  invoke after the adaptive policy and every required factor have succeeded.
"""

import hashlib
import secrets

from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from backend import config as cfg
from backend.config import (
    SESSION_COOKIE_NAME,
    SESSION_COOKIE_SECURE,
    SESSION_DURATION_SECONDS,
)
from backend.database import get_db
from backend.models import (
    User,
    UserSession,
    LoginAttempt,
    AuditLog,
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# --------------------------------------------------
# SESSION ISSUANCE
# --------------------------------------------------

def issue_authenticated_session(
    db: Session,
    user: User,
    response: Response,
    authentication_method: str,
    source_ip: str | None = None,
    risk_score: int = 0,
    risk_level: str = "LOW",
    record_login_attempt: bool = True,
    request: Request | None = None,
    context: dict | None = None,
    login_challenge_id: str | None = None,
):
    """
    Create an authenticated session after the policy-required
    authentication has fully succeeded.

    The raw session token is returned only as an HttpOnly cookie.
    PostgreSQL stores only its SHA-256 digest.
    """

    if not user or not user.is_active:
        raise ValueError("Cannot create a session for an inactive user")

    if not authentication_method:
        raise ValueError("Authentication method is required")

    # Local imports avoid an import cycle (device_trust -> session config).
    from backend.auth import attempt_limits, login_throttle
    from backend.auth.device_trust import (
        device_hash_from_request,
        ensure_device_identifier,
        touch_trusted_device,
        trust_device_after_mfa,
    )
    from backend.models import AuthenticationTransaction

    context = context or {}
    correlation_id = context.get("correlation_id")
    now = utc_now()

    # A new login replaces whatever session this browser was holding
    # (prevents session fixation and leaves no orphaned live session).
    if request is not None:
        previous = get_session_by_token(db, request.cookies.get(SESSION_COOKIE_NAME))
        if previous is not None and not previous.is_revoked:
            revoke_session(db, previous, "replaced", source_ip)

    session_token = secrets.token_urlsafe(32)
    token_digest = hash_session_token(session_token)
    expires_at = now + timedelta(seconds=SESSION_DURATION_SECONDS)

    new_session = UserSession(
        user_id=user.id,
        token_digest=token_digest,
        expires_at=expires_at,
        is_revoked=False,
        created_at=now,
        last_seen_at=now,
        authentication_method=authentication_method,
        source_ip=source_ip,
        last_seen_ip=source_ip,
    )

    db.add(new_session)

    if record_login_attempt:
        db.add(LoginAttempt(
            user_id=user.id,
            username=user.username,
            source_ip=context.get("source_ip", source_ip),
            country_code=context.get("country_code"),
            latitude=context.get("latitude"),
            longitude=context.get("longitude"),
            risk_score=risk_score,
            risk_level=risk_level,
            decision="ALLOW",
            authentication_method=authentication_method,
            success=True,
            correlation_id=correlation_id,
            device_status=context.get("device_status"),
        ))

    # Device trust: only a completed factor establishes trust.
    device = None
    if authentication_method != "PASSWORD":
        device = trust_device_after_mfa(db, user, request, response,
                                        authentication_method, correlation_id)
    else:
        touch_trusted_device(db, user.id, device_hash_from_request(request))
    if device is not None:
        new_session.device_id = device.id
        new_session.device_binding = device.device_identifier_hash
    else:
        new_session.device_binding = ensure_device_identifier(request, response)

    db.flush()

    # Close the durable login-transaction record, if there is one.
    if login_challenge_id:
        digest = hashlib.sha256(login_challenge_id.encode("utf-8")).hexdigest()
        txn = db.query(AuthenticationTransaction).filter_by(challenge_digest=digest).first()
        if txn is not None:
            txn.status = "completed"
            txn.completed_method = authentication_method
            txn.completed_at = now
            txn.session_id = new_session.id

    attempt_limits.reset(f"login_fail:user:{user.id}")
    login_throttle.record_success(user.username)

    db.add(AuditLog(
        user_id=user.id,
        event_type="AUTHENTICATION_COMPLETED",  # session created
        description=f"Authentication completed using {authentication_method}",
        source_ip=source_ip,
        severity="INFO",
        correlation_id=correlation_id,
        details={
            "session_id": new_session.id,
            "authentication_method": authentication_method,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "expires_at": expires_at.isoformat(),
            "device_id": device.id if device is not None else None,
        },
    ))

    # Commit before issuing the cookie.
    db.commit()

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session_token,
        max_age=SESSION_DURATION_SECONDS,
        httponly=True,
        secure=SESSION_COOKIE_SECURE,
        samesite="lax",
        path="/",
    )

    return {
        "status": "success",
        "message": "Authentication completed successfully",
        "authentication_method": authentication_method,
        "session_id": new_session.id,
        "expires_at": expires_at.isoformat(),
        "user": {
            "id": user.id,
            "username": user.username,
            "role": user.role,
        },
    }


# --------------------------------------------------
# SESSION VALIDATION
# --------------------------------------------------

def get_session_by_token(db: Session, token: str | None) -> UserSession | None:
    if not token:
        return None
    return db.query(UserSession).filter(
        UserSession.token_digest == hash_session_token(token)
    ).first()


def require_active_session(request: Request, db: Session) -> UserSession:
    """
    Return the caller's active session or raise 401.

    Rejects missing, unknown, revoked and expired sessions, and sessions
    whose user has been deactivated. Expired sessions are marked revoked.
    """

    user_session = get_session_by_token(
        db, request.cookies.get(SESSION_COOKIE_NAME)
    )

    if user_session is None:
        raise HTTPException(status_code=401, detail="Authentication required")

    if user_session.is_revoked:
        # A revoked token coming back is a possible replay of a stolen cookie.
        # Logged once per session per hour so a stale tab cannot flood the log.
        from backend.auth import attempt_limits
        from backend.auth.client_context import get_client_ip
        if attempt_limits.hit(f"revoked_presented:{user_session.id}", 3600) == 1:
            db.add(AuditLog(
                user_id=user_session.user_id,
                event_type="REVOKED_SESSION_PRESENTED",
                description="A revoked session token was presented again",
                source_ip=get_client_ip(request),
                severity="WARNING",
                details={"session_id": user_session.id, "revoked_reason": user_session.revoked_reason},
            ))
            db.commit()
        raise HTTPException(status_code=401, detail="Invalid or revoked session")

    now = utc_now()

    if _as_utc(user_session.expires_at) <= now:
        user_session.is_revoked = True
        user_session.revoked_at = now
        user_session.revoked_reason = "expired"
        db.add(AuditLog(
            user_id=user_session.user_id,
            event_type="SESSION_EXPIRED",
            description="Expired session presented and invalidated",
            severity="INFO",
            details={"session_id": user_session.id},
        ))
        db.commit()
        raise HTTPException(status_code=401, detail="Session expired")

    if not user_session.user or not user_session.user.is_active:
        raise HTTPException(status_code=401, detail="User account unavailable")

    # Idle timeout.
    idle_limit = int(cfg.SESSION_IDLE_TIMEOUT_SECONDS)
    last_seen = _as_utc(user_session.last_seen_at) if user_session.last_seen_at else None
    if idle_limit > 0 and last_seen is not None and (now - last_seen).total_seconds() > idle_limit:
        _reject(db, user_session, "idle_timeout", "SESSION_IDLE_TIMEOUT", "INFO",
                "Session revoked after inactivity", None, {"idle_limit_seconds": idle_limit})
        raise HTTPException(status_code=401, detail="Session expired after inactivity")

    from backend.auth.client_context import get_client_ip
    from backend.auth.device_trust import device_hash_from_request
    from backend.risk_engine.providers import get_ip_reputation_provider

    client_ip = get_client_ip(request)

    # Device binding: a session cookie presented from a browser without the
    # device identifier it was issued to is treated as a stolen session.
    if user_session.device_binding and device_hash_from_request(request) != user_session.device_binding:
        _reject(db, user_session, "device_mismatch", "SESSION_REUSE_DETECTED", "CRITICAL",
                "Session cookie presented from a different device; session revoked",
                client_ip, {"issued_ip": user_session.source_ip})
        raise HTTPException(status_code=401, detail="Session is not valid on this device")

    # Network change: a threat-listed address ends the session; any other
    # change is recorded once per new address.
    if client_ip and client_ip != user_session.last_seen_ip:
        category = get_ip_reputation_provider().lookup(client_ip).category
        if category == "threat":
            _reject(db, user_session, "threat_ip", "SESSION_REVOKED_THREAT_IP", "CRITICAL",
                    "Session used from a threat-listed address; session revoked",
                    client_ip, {"previous_ip": user_session.last_seen_ip})
            raise HTTPException(status_code=401, detail="Session revoked by security policy")
        if user_session.last_seen_ip is not None:
            db.add(AuditLog(
                user_id=user_session.user_id,
                event_type="SESSION_IP_CHANGED",
                description="Session used from a new network address",
                source_ip=client_ip,
                severity="WARNING",
                details={"session_id": user_session.id,
                         "previous_ip": user_session.last_seen_ip,
                         "ip_category": category},
            ))
        user_session.last_seen_ip = client_ip

    user_session.last_seen_at = now
    db.commit()

    return user_session


def _reject(db, user_session, reason, event_type, severity, description, source_ip, extra):
    revoke_session(db, user_session, reason, source_ip)
    db.add(AuditLog(
        user_id=user_session.user_id,
        event_type=event_type,
        description=description,
        source_ip=source_ip,
        severity=severity,
        details={"session_id": user_session.id, **(extra or {})},
    ))
    db.commit()


def get_current_session(
    request: Request,
    db: Session = Depends(get_db),
) -> UserSession:
    """FastAPI dependency: the caller's active session."""
    return require_active_session(request, db)


def get_current_user(
    current_session: UserSession = Depends(get_current_session),
) -> User:
    """FastAPI dependency: the user behind the caller's active session."""
    return current_session.user


# --------------------------------------------------
# SESSION REVOCATION
# --------------------------------------------------

def revoke_session(
    db: Session,
    user_session: UserSession,
    reason: str,
    source_ip: str | None = None,
) -> bool:
    """Revoke one session. Returns False if it was already revoked."""

    if user_session.is_revoked:
        return False

    user_session.is_revoked = True
    user_session.revoked_at = utc_now()
    user_session.revoked_reason = reason

    db.add(AuditLog(
        user_id=user_session.user_id,
        event_type="SESSION_REVOKED",
        description=f"Session revoked ({reason})",
        source_ip=source_ip,
        severity="INFO",
        details={"session_id": user_session.id, "reason": reason},
    ))

    return True


def clear_session_cookie(response: Response):
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=SESSION_COOKIE_SECURE,
        samesite="lax",
    )


def logout_current_session(
    request: Request,
    response: Response,
    db: Session,
    source_ip: str | None = None,
) -> bool:
    """
    Revoke the session named by the request cookie (if any) and clear
    the cookie. Idempotent: logging out twice is not an error.
    """

    revoked = False
    user_session = get_session_by_token(
        db, request.cookies.get(SESSION_COOKIE_NAME)
    )

    if user_session is not None and not user_session.is_revoked:
        revoke_session(db, user_session, "logout", source_ip)
        db.add(AuditLog(
            user_id=user_session.user_id,
            event_type="USER_LOGOUT",
            description="User logged out",
            source_ip=source_ip,
            severity="INFO",
            details={"session_id": user_session.id},
        ))
        db.commit()
        revoked = True

    clear_session_cookie(response)
    return revoked


def session_to_dict(user_session: UserSession, current_id: int | None = None) -> dict:
    """Public view of a session. Never includes the token or its digest."""

    now = utc_now()
    expired = _as_utc(user_session.expires_at) <= now

    return {
        "id": user_session.id,
        "authentication_method": user_session.authentication_method,
        "source_ip": user_session.source_ip,
        "created_at": user_session.created_at.isoformat() if user_session.created_at else None,
        "last_seen_at": user_session.last_seen_at.isoformat() if user_session.last_seen_at else None,
        "expires_at": user_session.expires_at.isoformat(),
        "revoked_at": user_session.revoked_at.isoformat() if user_session.revoked_at else None,
        "revoked_reason": user_session.revoked_reason,
        "active": (not user_session.is_revoked) and not expired,
        "current": user_session.id == current_id,
    }
