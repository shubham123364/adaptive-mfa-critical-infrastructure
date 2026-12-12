"""
Push MFA routes (laboratory simulator - see backend/auth/push.py).

Login side (holder of the login transaction):
  POST /mfa/push/request            create a challenge, returns the number to display
  GET  /mfa/push/status/{id}        poll status
  POST /mfa/push/cancel             cancel pending challenges of this login
  POST /mfa/push/complete           exchange an approved challenge for a session

Device side (authenticated by the per-user device token from enrollment):
  GET  /mfa/push/device/pending     this user's pending requests (no number)
  POST /mfa/push/device/respond     approve (number required) or deny

Lab operator console (global PUSH_SIMULATOR_TOKEN, kept for compatibility):
  GET  /mfa/push/simulator/pending
  POST /mfa/push/simulator/respond  same number-matching rules as the device

Enrollment:
  POST /mfa/push/enroll             issues the device token once
  POST /mfa/push/disable            removes push; the device token stops working
"""

import os
import secrets

from datetime import datetime, timezone

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Request,
    Response,
)
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.auth.client_context import get_client_ip as _lab_client_ip
from backend.config import PRIVILEGED_ROLES
from backend.database import get_db
from backend.models import User, MFAMethod, PushChallenge, AuditLog
from backend.auth.push import (
    CHALLENGE_EXPIRY_SECONDS,
    MAX_NUMBER_ATTEMPTS,
    check_request_limits,
    create_push_challenge,
    expire_stale_challenges,
    find_push_method_by_device_token,
    is_expired,
    issue_device_token,
)
from backend.auth.login_challenges import (
    get_login_challenge,
    consume_login_challenge,
    delete_login_challenge,
)
from backend.auth.enrollment_guard import authorize_factor_change, enabled_factor_count
from backend.auth.session_service import issue_authenticated_session


router = APIRouter(
    prefix="/mfa/push",
    tags=["Push MFA (simulator)"]
)


def simulator_token() -> str | None:
    return os.getenv("PUSH_SIMULATOR_TOKEN")


# --------------------------------------------------
# SCHEMAS
# --------------------------------------------------

class PushEnrollmentRequest(BaseModel):
    username: str
    password: str
    device_name: str = Field(default="Lab push simulator", max_length=100)


class PushDisableRequest(BaseModel):
    username: str
    password: str


class PushRequest(BaseModel):
    login_challenge_id: str = Field(min_length=20, max_length=200)


class PushCancelRequest(BaseModel):
    login_challenge_id: str = Field(min_length=20, max_length=200)
    challenge_id: str | None = Field(default=None, max_length=200)


class PushSimulatorResponse(BaseModel):
    challenge_id: str = Field(max_length=200)
    # Required to approve; ignored for deny.
    number_code: str | None = Field(default=None, pattern=r"^[0-9]{6}$")
    decision: str = Field(pattern=r"^(approve|deny)$")


class PushCompletionRequest(BaseModel):
    challenge_id: str = Field(max_length=200)
    login_challenge_id: str = Field(min_length=20, max_length=200)


# --------------------------------------------------
# HELPERS
# --------------------------------------------------

def get_client_ip(request: Request) -> str | None:
    return _lab_client_ip(request)


def _bearer(authorization: str | None) -> str | None:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    return authorization[7:].strip() or None


def require_simulator_token(authorization: str | None):
    configured = simulator_token()

    if not configured:
        raise HTTPException(
            status_code=503,
            detail="Push simulator is not configured"
        )

    supplied_token = _bearer(authorization)

    if not supplied_token:
        raise HTTPException(
            status_code=401,
            detail="Simulator authorization required"
        )

    if not secrets.compare_digest(supplied_token, configured):
        raise HTTPException(
            status_code=403,
            detail="Invalid simulator authorization"
        )


def require_device(authorization: str | None, db: Session) -> MFAMethod:
    method = find_push_method_by_device_token(db, _bearer(authorization))
    if method is None:
        raise HTTPException(status_code=401, detail="Unknown or revoked push device")
    return method


def pending_view(item: PushChallenge, login_challenge: dict | None) -> dict:
    """What an approver sees. The number is deliberately absent."""
    return {
        "challenge_id": item.challenge_id,
        "username": item.user.username,
        "source_ip": item.source_ip,
        "risk_level": (login_challenge or {}).get("risk_level"),
        "risk_score": (login_challenge or {}).get("risk_score"),
        "created_at": item.created_at.isoformat() if item.created_at else None,
        "expires_at": item.expires_at.isoformat(),
    }


def list_pending(db: Session, user_id: int | None) -> list[dict]:
    expire_stale_challenges(db, user_id)
    now = datetime.now(timezone.utc)
    query = db.query(PushChallenge).filter(
        PushChallenge.status == "pending",
        PushChallenge.expires_at > now,
    )
    if user_id is not None:
        query = query.filter(PushChallenge.user_id == user_id)
    items = query.order_by(PushChallenge.created_at.asc()).all()
    return [pending_view(item, get_login_challenge(item.login_challenge_id)) for item in items]


def respond_to_challenge(
    db: Session,
    data: PushSimulatorResponse,
    approval_source: str,
    restrict_to_user_id: int | None,
):
    """Shared approve/deny logic with number matching and lockout."""

    query = db.query(PushChallenge).filter(
        PushChallenge.challenge_id == data.challenge_id
    )
    if restrict_to_user_id is not None:
        query = query.filter(PushChallenge.user_id == restrict_to_user_id)
    challenge = query.with_for_update().first()

    if not challenge:
        raise HTTPException(status_code=404, detail="Push challenge not found")

    if challenge.status != "pending":
        raise HTTPException(status_code=409, detail="Push challenge already processed")

    now = datetime.now(timezone.utc)

    if is_expired(challenge):
        challenge.status = "expired"
        db.add(AuditLog(
            user_id=challenge.user_id,
            event_type="PUSH_MFA_EXPIRED",
            description="Push MFA approval request expired",
            source_ip=challenge.source_ip,
            severity="WARNING",
        ))
        db.commit()
        raise HTTPException(status_code=410, detail="Push challenge expired")

    if data.decision == "approve":
        if not data.number_code or not secrets.compare_digest(
            challenge.number_code, data.number_code
        ):
            challenge.attempts = (challenge.attempts or 0) + 1
            locked = challenge.attempts >= MAX_NUMBER_ATTEMPTS
            if locked:
                challenge.status = "denied"
                challenge.responded_at = now
            db.add(AuditLog(
                user_id=challenge.user_id,
                event_type="PUSH_NUMBER_MISMATCH",
                description="Approval attempted with the wrong matching number",
                source_ip=challenge.source_ip,
                severity="CRITICAL" if locked else "WARNING",
                details={
                    "attempts": challenge.attempts,
                    "locked": locked,
                    "approval_source": approval_source,
                },
            ))
            if locked:
                delete_login_challenge(challenge.login_challenge_id)
            db.commit()
            if locked:
                raise HTTPException(
                    status_code=423,
                    detail="Too many wrong numbers; this request was denied"
                )
            raise HTTPException(status_code=401, detail="Invalid number matching code")

    challenge.status = "approved" if data.decision == "approve" else "denied"
    challenge.responded_at = now

    if challenge.status == "denied":
        # A denied prompt ends the login transaction.
        delete_login_challenge(challenge.login_challenge_id)

    db.add(AuditLog(
        user_id=challenge.user_id,
        event_type=f"PUSH_MFA_{challenge.status.upper()}",
        description=f"Push MFA request {challenge.status}",
        source_ip=challenge.source_ip,
        severity="INFO" if challenge.status == "approved" else "WARNING",
        details={"approval_source": approval_source},
    ))

    db.commit()

    return {
        "status": challenge.status,
        "message": f"Push request {challenge.status}"
    }


# --------------------------------------------------
# PUSH MFA ENROLLMENT
# --------------------------------------------------

@router.post("/enroll")
def enroll_push(
    data: PushEnrollmentRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    user = authorize_factor_change(
        request, db, data.username, data.password, "PUSH_ENROLL"
    )

    device_token, digest = issue_device_token()

    method = db.query(MFAMethod).filter(
        MFAMethod.user_id == user.id,
        MFAMethod.method_type == "PUSH"
    ).first()

    rotated = method is not None

    if method is None:
        method = MFAMethod(user_id=user.id, method_type="PUSH")
        db.add(method)

    method.is_enabled = True
    method.device_token_digest = digest
    method.device_name = data.device_name

    db.add(AuditLog(
        user_id=user.id,
        event_type="PUSH_MFA_ENROLLED",
        description="Push simulator device registered" + (" (token rotated)" if rotated else ""),
        source_ip=get_client_ip(request),
        severity="INFO",
        details={
            "mode": "academic_simulator",
            "device_name": data.device_name,
            "token_rotated": rotated,
        }
    ))

    db.commit()

    return {
        "status": "success",
        "message": "Push simulator device registered",
        "method": "PUSH",
        "device_token": device_token,
        "approval_page": "/push-approval",
        "security_note": (
            "Academic simulator. Store this device token only on the "
            "approving device; it is shown once and can be revoked by "
            "re-enrolling or disabling push."
        )
    }


@router.post("/disable")
def disable_push(
    data: PushDisableRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    user = authorize_factor_change(
        request, db, data.username, data.password, "PUSH_DISABLE"
    )

    method = db.query(MFAMethod).filter(
        MFAMethod.user_id == user.id,
        MFAMethod.method_type == "PUSH"
    ).first()

    if not method:
        raise HTTPException(status_code=404, detail="Push is not enrolled")

    if (
        method.is_enabled
        and (user.role or "").lower() in PRIVILEGED_ROLES
        and enabled_factor_count(db, user.id) <= 1
    ):
        raise HTTPException(status_code=409, detail="Privileged accounts must keep at least one factor")

    db.delete(method)
    db.add(AuditLog(
        user_id=user.id,
        event_type="PUSH_MFA_DISABLED",
        description="Push simulator device removed",
        source_ip=get_client_ip(request),
        severity="WARNING",
    ))
    db.commit()
    return {"status": "success", "message": "Push disabled"}


# --------------------------------------------------
# REQUEST PUSH FOR AN EXISTING LOGIN
# --------------------------------------------------

@router.post("/request")
def request_push(
    data: PushRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    login_challenge = get_login_challenge(
        data.login_challenge_id
    )

    if not login_challenge:
        raise HTTPException(
            status_code=410,
            detail="Login challenge expired or invalid"
        )

    user = db.query(User).filter(
        User.id == login_challenge["user_id"],
        User.is_active.is_(True)
    ).first()

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Authentication user is unavailable"
        )

    allowed_methods = {
        item.upper()
        for item in login_challenge.get("allowed_methods", [])
    }

    if "PUSH" not in allowed_methods:
        raise HTTPException(
            status_code=403,
            detail="Push MFA is not allowed for this login"
        )

    source_ip = get_client_ip(request)

    expire_stale_challenges(db, user.id)

    reason = check_request_limits(db, user.id, source_ip)
    if reason == "pending_limit":
        raise HTTPException(status_code=429, detail="Too many pending push requests")
    if reason == "rate_limit":
        raise HTTPException(status_code=429, detail="Too many push requests; try again later")

    challenge = create_push_challenge(
        user_id=user.id,
        source_ip=source_ip,
        login_challenge_id=data.login_challenge_id,
        db=db,
        correlation_id=login_challenge.get("correlation_id"),
    )

    return {
        "status": "pending",
        "challenge_id": challenge.challenge_id,
        # Shown on the LOGIN screen only; the approver must type it.
        "number_code": challenge.number_code,
        "expires_at": challenge.expires_at.isoformat(),
        "expires_in": CHALLENGE_EXPIRY_SECONDS,
        "message": "Enter this number on your registered push device to approve"
    }


# --------------------------------------------------
# LOGIN CLIENT: CHECK PUSH STATUS
# --------------------------------------------------

@router.get("/status/{challenge_id}")
def push_status(
    challenge_id: str,
    login_challenge_id: str,
    db: Session = Depends(get_db)
):
    challenge = db.query(PushChallenge).filter(
        PushChallenge.challenge_id == challenge_id,
        PushChallenge.login_challenge_id == login_challenge_id
    ).first()

    if not challenge:
        raise HTTPException(
            status_code=404,
            detail="Push challenge not found"
        )

    if challenge.status == "pending" and is_expired(challenge):
        expire_stale_challenges(db, challenge.user_id)
        db.refresh(challenge)

    # Denied/expired/cancelled are final; report them even after the
    # login transaction has been removed.
    if challenge.status in {"pending", "approved"}:
        login_challenge = get_login_challenge(login_challenge_id)
        if (
            not login_challenge
            or login_challenge["user_id"] != challenge.user_id
        ):
            raise HTTPException(
                status_code=410,
                detail="Associated login challenge is expired or invalid"
            )

    return {
        "status": challenge.status,
        "expires_at": challenge.expires_at.isoformat()
    }


# --------------------------------------------------
# LOGIN CLIENT: CANCEL
# --------------------------------------------------

@router.post("/cancel")
def cancel_push(
    data: PushCancelRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    query = db.query(PushChallenge).filter(
        PushChallenge.login_challenge_id == data.login_challenge_id,
        PushChallenge.status == "pending",
    )
    if data.challenge_id:
        query = query.filter(PushChallenge.challenge_id == data.challenge_id)

    pending = query.with_for_update().all()

    if not pending:
        raise HTTPException(status_code=404, detail="No pending push request for this login")

    now = datetime.now(timezone.utc)
    for challenge in pending:
        challenge.status = "cancelled"
        challenge.responded_at = now
        db.add(AuditLog(
            user_id=challenge.user_id,
            event_type="PUSH_MFA_CANCELLED",
            description="Push request cancelled by the login client",
            source_ip=get_client_ip(request),
            severity="INFO",
        ))
    db.commit()

    return {"status": "cancelled", "cancelled": len(pending)}


# --------------------------------------------------
# DEVICE: LIST AND RESPOND (per-user device token)
# --------------------------------------------------

@router.get("/device/pending")
def device_pending(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db)
):
    method = require_device(authorization, db)
    method.last_used_at = datetime.now(timezone.utc)
    db.commit()
    challenges = list_pending(db, method.user_id)
    return {
        "device_name": method.device_name,
        "username": method.user.username,
        "pending_count": len(challenges),
        "challenges": challenges,
    }


@router.post("/device/respond")
def device_respond(
    data: PushSimulatorResponse,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db)
):
    method = require_device(authorization, db)
    return respond_to_challenge(db, data, "registered_device", method.user_id)


# --------------------------------------------------
# LAB OPERATOR CONSOLE (global token, legacy paths)
# --------------------------------------------------

@router.get("/simulator/pending")
def simulator_pending(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db)
):
    require_simulator_token(authorization)
    challenges = list_pending(db, None)
    return {
        "pending_count": len(challenges),
        "challenges": challenges
    }


@router.post("/simulator/respond")
def simulator_respond(
    data: PushSimulatorResponse,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db)
):
    require_simulator_token(authorization)
    return respond_to_challenge(db, data, "operator_console", None)


# --------------------------------------------------
# COMPLETE LOGIN AFTER APPROVAL
# --------------------------------------------------

@router.post("/complete")
def complete_push_login(
    data: PushCompletionRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db)
):
    challenge = db.query(PushChallenge).filter(
        PushChallenge.challenge_id == data.challenge_id,
        PushChallenge.login_challenge_id == data.login_challenge_id
    ).with_for_update().first()

    if not challenge:
        raise HTTPException(
            status_code=404,
            detail="Push challenge not found"
        )

    if challenge.status == "denied":
        raise HTTPException(status_code=403, detail="Push request was denied")

    if challenge.status != "approved" or not challenge.responded_at:
        raise HTTPException(
            status_code=409,
            detail="Push approval has not been completed"
        )

    login_challenge = get_login_challenge(
        data.login_challenge_id
    )

    if (
        not login_challenge
        or login_challenge["user_id"] != challenge.user_id
    ):
        raise HTTPException(
            status_code=410,
            detail="Login challenge expired, consumed or invalid"
        )

    allowed_methods = {
        item.upper()
        for item in login_challenge.get("allowed_methods", [])
    }

    if "PUSH" not in allowed_methods:
        raise HTTPException(
            status_code=403,
            detail="Push MFA is not allowed for this login"
        )

    user = db.query(User).filter(
        User.id == challenge.user_id,
        User.is_active.is_(True)
    ).first()

    if not user:
        raise HTTPException(
            status_code=401,
            detail="User account is unavailable"
        )

    consumed = consume_login_challenge(
        data.login_challenge_id,
        user.id
    )

    if not consumed:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Login challenge expired, consumed or invalid"
        )

    # The Redis login challenge has now been consumed.
    # The session service commits this database transaction.
    challenge.status = "completed"

    method = db.query(MFAMethod).filter(
        MFAMethod.user_id == user.id,
        MFAMethod.method_type == "PUSH",
    ).first()
    if method:
        method.last_used_at = datetime.now(timezone.utc)

    db.add(AuditLog(
        user_id=user.id,
        event_type="PUSH_MFA_VERIFIED",
        description="Push MFA approval completed login transaction",
        source_ip=get_client_ip(request),
        severity="INFO",
    ))

    try:
        session_result = issue_authenticated_session(
            db=db,
            user=user,
            response=response,
            authentication_method="PASSWORD_PUSH",
            source_ip=get_client_ip(request),
            risk_score=consumed["risk_score"],
            risk_level=consumed["risk_level"],
            request=request,
            context=consumed,
            login_challenge_id=data.login_challenge_id,
        )
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail="Session issuance failed. Please start a new login."
        )

    return {
        "status": "success",
        "message": "Password and Push MFA verified successfully",
        "next_step": "AUTHENTICATED",
        "session": session_result,
        "user": {
            "id": user.id,
            "username": user.username,
            "role": user.role
        }
    }
