"""
Push MFA laboratory simulator: service layer.

This is a SIMULATOR. There is no mobile app or push provider (APNs/FCM).
A "device" is any browser holding the device token issued at enrollment;
it polls for pending requests instead of receiving a push notification.

Security properties implemented:
- every push challenge is bound to one user and one login transaction;
- number matching: the 6-digit number is shown ONLY on the
  login screen; the approver must type it, it is never sent to the device;
- 3 wrong numbers lock the challenge (denied);
- challenges expire after 60 s and are single-use (approved -> completed);
- pending-request cap, per-user request rate limit and bombing alerts.
"""

import hashlib
import secrets
import string
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from backend.auth import attempt_limits
from backend.models import AuditLog, MFAMethod, PushChallenge


CHALLENGE_EXPIRY_SECONDS = 60
MAX_PENDING_PER_USER = 3
MAX_REQUESTS_PER_WINDOW = 5          # push requests per user per window
REQUEST_WINDOW_SECONDS = 10 * 60
MAX_NUMBER_ATTEMPTS = 3


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def generate_challenge_id():
    """Generate a cryptographically secure challenge identifier."""
    return secrets.token_urlsafe(32)


def generate_number_code():
    """Generate a cryptographically secure six-digit code."""
    return ''.join(
        secrets.choice(string.digits)
        for _ in range(6)
    )


def hash_device_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def issue_device_token() -> tuple[str, str]:
    """Return (raw token shown once, digest stored in the database)."""
    token = secrets.token_urlsafe(32)
    return token, hash_device_token(token)


def find_push_method_by_device_token(db: Session, token: str | None) -> MFAMethod | None:
    if not token:
        return None
    return db.query(MFAMethod).filter(
        MFAMethod.method_type == "PUSH",
        MFAMethod.is_enabled.is_(True),
        MFAMethod.device_token_digest == hash_device_token(token),
    ).first()


def expire_stale_challenges(db: Session, user_id: int | None = None) -> int:
    """Mark pending challenges past expiry as expired (with audit rows)."""

    now = utc_now()
    query = db.query(PushChallenge).filter(
        PushChallenge.status == "pending",
        PushChallenge.expires_at <= now,
    )
    if user_id is not None:
        query = query.filter(PushChallenge.user_id == user_id)

    stale = query.all()
    for challenge in stale:
        challenge.status = "expired"
        db.add(AuditLog(
            user_id=challenge.user_id,
            event_type="PUSH_MFA_EXPIRED",
            description="Push MFA approval request expired",
            source_ip=challenge.source_ip,
            severity="WARNING",
            details={"challenge_id_prefix": challenge.challenge_id[:8]},
        ))
    if stale:
        db.commit()
    return len(stale)


def check_request_limits(db: Session, user_id: int, source_ip: str | None) -> str | None:
    """
    Apply anti-bombing limits before creating a push challenge.
    Returns None if allowed, otherwise a reason string (caller sends 429).
    """

    window_key = f"push_requests:user:{user_id}"
    requests_in_window = attempt_limits.hit(window_key, REQUEST_WINDOW_SECONDS)

    now = utc_now()
    pending = db.query(PushChallenge).filter(
        PushChallenge.user_id == user_id,
        PushChallenge.status == "pending",
        PushChallenge.expires_at > now,
    ).count()

    reason = None
    if pending >= MAX_PENDING_PER_USER:
        reason = "pending_limit"
    elif requests_in_window > MAX_REQUESTS_PER_WINDOW:
        reason = "rate_limit"

    if reason:
        db.add(AuditLog(
            user_id=user_id,
            event_type="PUSH_MFA_THROTTLED",
            description="Push request refused by anti-bombing limits",
            source_ip=source_ip,
            severity="WARNING",
            details={
                "reason": reason,
                "pending": pending,
                "requests_in_window": requests_in_window,
                "window_seconds": REQUEST_WINDOW_SECONDS,
            },
        ))
        # One HIGH alert per window when the pattern looks like MFA bombing.
        if requests_in_window > MAX_REQUESTS_PER_WINDOW and \
                attempt_limits.hit(f"push_bombing_alert:user:{user_id}", REQUEST_WINDOW_SECONDS) == 1:
            db.add(AuditLog(
                user_id=user_id,
                event_type="PUSH_BOMBING_SUSPECTED",
                description="Repeated push requests for one account (possible MFA fatigue attack)",
                source_ip=source_ip,
                severity="CRITICAL",
                details={
                    "requests_in_window": requests_in_window,
                    "window_seconds": REQUEST_WINDOW_SECONDS,
                },
            ))
        db.commit()

    return reason


def create_push_challenge(
    user_id: int,
    source_ip: str | None,
    login_challenge_id: str,
    db: Session,
    correlation_id: str | None = None,
):
    """Create a push challenge linked to a login transaction."""

    if not login_challenge_id:
        raise ValueError("Login challenge ID is required")

    now = utc_now()

    challenge = PushChallenge(
        user_id=user_id,
        challenge_id=generate_challenge_id(),
        login_challenge_id=login_challenge_id,
        number_code=generate_number_code(),
        status="pending",
        attempts=0,
        source_ip=source_ip,
        created_at=now,
        expires_at=now + timedelta(
            seconds=CHALLENGE_EXPIRY_SECONDS
        )
    )

    db.add(challenge)

    db.add(AuditLog(
        user_id=user_id,
        event_type="PUSH_MFA_REQUESTED",
        description="Push MFA challenge linked to login transaction",
        source_ip=source_ip,
        severity="INFO",
        correlation_id=correlation_id,
        details={
            "login_challenge_id_prefix": login_challenge_id[:8]
        }
    ))

    db.commit()
    db.refresh(challenge)

    return challenge


def is_expired(challenge: PushChallenge) -> bool:
    return _as_utc(challenge.expires_at) <= utc_now()
