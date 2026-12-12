"""
Who may enroll, change or remove an authentication factor.

Rule (fixes the Phase 1 "stolen password adds attacker factor" finding):

1. The account already has an enabled factor:
   the caller must hold an active session that was itself created with a
   factor (authentication_method != "PASSWORD"), and must re-enter the
   password. A stolen password alone - or a password-only session obtained
   with it - cannot add, replace or remove a factor.

2. The account has no enabled factor yet (first-factor bootstrap):
   the password is sufficient, because there is no stronger credential to
   ask for. This is audited as MFA_BOOTSTRAP_ENROLLMENT. A production system
   would use an out-of-band enrollment code instead; this is documented as a
   limitation of the laboratory prototype.
"""

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from backend.auth.client_context import get_client_ip as _lab_client_ip
from backend.auth.password import verify_password
from backend.auth.session_service import get_session_by_token, require_active_session
from backend.config import SESSION_COOKIE_NAME
from backend.models import AuditLog, MFAMethod, User


def enabled_factor_count(db: Session, user_id: int) -> int:
    return db.query(MFAMethod).filter(
        MFAMethod.user_id == user_id,
        MFAMethod.is_enabled.is_(True),
    ).count()


def _client_ip(request: Request) -> str | None:
    return _lab_client_ip(request)


def authorize_factor_change(
    request: Request,
    db: Session,
    username: str,
    password: str,
    action: str,
) -> User:
    """
    Return the user if the caller may change factors, otherwise raise.

    `action` is a short label for the audit log, e.g. "TOTP_ENROLL".
    """

    user = db.query(User).filter(User.username == username).first()

    if not user or not user.is_active or not verify_password(password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    if enabled_factor_count(db, user.id) == 0:
        db.add(AuditLog(
            user_id=user.id,
            event_type="MFA_BOOTSTRAP_ENROLLMENT",
            description="First factor change authorised by password (no factor enrolled yet)",
            source_ip=_client_ip(request),
            severity="WARNING",
            details={"action": action},
        ))
        db.commit()
        return user

    # The account already has a factor: demand an MFA-backed session.
    if get_session_by_token(db, request.cookies.get(SESSION_COOKIE_NAME)) is None:
        _deny(db, user, request, action, "no_session")
        raise HTTPException(
            status_code=401,
            detail="Sign in with an existing factor before changing authentication methods",
        )

    session = require_active_session(request, db)

    if session.user_id != user.id:
        _deny(db, user, request, action, "session_user_mismatch")
        raise HTTPException(status_code=403, detail="Session does not belong to this account")

    if (session.authentication_method or "PASSWORD") == "PASSWORD":
        _deny(db, user, request, action, "password_only_session")
        raise HTTPException(
            status_code=403,
            detail="Changing authentication methods requires a session verified with an existing factor",
        )

    return user


def _deny(db: Session, user: User, request: Request, action: str, reason: str):
    db.add(AuditLog(
        user_id=user.id,
        event_type="MFA_CHANGE_DENIED",
        description="Factor change refused",
        source_ip=_client_ip(request),
        severity="WARNING",
        details={"action": action, "reason": reason},
    ))
    db.commit()
