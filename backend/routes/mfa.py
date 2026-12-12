
import base64
import io

import pyotp
import qrcode

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.auth.client_context import get_client_ip as _lab_client_ip
from backend.database import get_db
from backend.models import User, MFAMethod, AuditLog, LoginAttempt
from backend.auth.password import verify_password
from backend.auth.totp import (
    generate_secret,
    encrypt_secret,
    decrypt_secret,
    generate_provisioning_uri,
    get_current_totp_step
)
from backend.auth.login_challenges import (
    get_login_challenge,
    consume_login_challenge,
    delete_login_challenge,
)
from backend.auth.session_service import issue_authenticated_session
from backend.auth.enrollment_guard import authorize_factor_change, enabled_factor_count
from backend.auth import attempt_limits
from backend.config import PRIVILEGED_ROLES


# Brute-force limits for six-digit codes (1,000,000 possibilities).
TOTP_MAX_FAILURES_PER_CHALLENGE = 5      # then the login transaction is burned
TOTP_MAX_FAILURES_PER_USER = 10          # across challenges, per window
TOTP_USER_WINDOW_SECONDS = 15 * 60
TOTP_CONFIRM_MAX_FAILURES = 5
TOTP_CONFIRM_WINDOW_SECONDS = 5 * 60


router = APIRouter(
    prefix="/mfa/totp",
    tags=["TOTP Authentication"]
)


class TOTPEnrollmentRequest(BaseModel):
    username: str
    password: str


class TOTPVerificationRequest(BaseModel):
    username: str
    password: str
    code: str = Field(pattern=r"^[0-9]{6}$")


class TOTPDisableRequest(BaseModel):
    username: str
    password: str


class TOTPLoginVerificationRequest(BaseModel):
    challenge_id: str = Field(min_length=20, max_length=200)
    code: str = Field(pattern=r"^[0-9]{6}$")


def authenticate_user(username, password, db):
    user = db.query(User).filter(
        User.username == username
    ).first()

    if (
        not user
        or not user.is_active
        or not verify_password(password, user.password_hash)
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    return user


def generate_qr_base64(uri):
    qr = qrcode.QRCode(
        version=1,
        box_size=8,
        border=4
    )

    qr.add_data(uri)
    qr.make(fit=True)

    image = qr.make_image(
        fill_color="black",
        back_color="white"
    )

    buffer = io.BytesIO()
    image.save(buffer, format="PNG")

    return base64.b64encode(
        buffer.getvalue()
    ).decode("utf-8")


# --------------------------------------------------
# TOTP ENROLLMENT
# --------------------------------------------------

@router.post("/enroll")
def enroll_totp(
    data: TOTPEnrollmentRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    user = authorize_factor_change(
        request, db, data.username, data.password, "TOTP_ENROLL"
    )

    existing = db.query(MFAMethod).filter(
        MFAMethod.user_id == user.id,
        MFAMethod.method_type == "TOTP"
    ).first()

    if existing and existing.is_enabled:
        raise HTTPException(
            status_code=409,
            detail="TOTP is already enabled"
        )

    if existing:
        secret = decrypt_secret(existing.secret_encrypted)
    else:
        secret = generate_secret()

        existing = MFAMethod(
            user_id=user.id,
            method_type="TOTP",
            secret_encrypted=encrypt_secret(secret),
            is_enabled=False
        )
        db.add(existing)

    uri = generate_provisioning_uri(
        user.username,
        secret
    )

    qr_image = generate_qr_base64(uri)

    db.add(AuditLog(
        user_id=user.id,
        event_type="TOTP_ENROLLMENT_STARTED",
        description="TOTP enrollment initiated",
        source_ip=_lab_client_ip(request),
        severity="INFO"
    ))

    db.commit()

    return {
        "status": "pending",
        "message": "Scan QR code and confirm using your authenticator app",
        "qr_code_base64": qr_image,
        "provisioning_uri": uri
    }


# --------------------------------------------------
# TOTP ENROLLMENT CONFIRMATION
# --------------------------------------------------

@router.post("/confirm")
def confirm_totp(
    data: TOTPVerificationRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    user = authorize_factor_change(
        request, db, data.username, data.password, "TOTP_CONFIRM"
    )

    confirm_key = f"totp_confirm_fail:user:{user.id}"
    if attempt_limits.count(confirm_key) >= TOTP_CONFIRM_MAX_FAILURES:
        raise HTTPException(
            status_code=429,
            detail="Too many invalid codes. Try again later."
        )

    method = db.query(MFAMethod).filter(
        MFAMethod.user_id == user.id,
        MFAMethod.method_type == "TOTP"
    ).with_for_update().first()

    if not method or method.is_enabled:
        raise HTTPException(
            status_code=400,
            detail="TOTP enrollment is not pending"
        )

    secret = decrypt_secret(
        method.secret_encrypted
    )

    current_step = get_current_totp_step()
    valid_step = None

    for step in (
        current_step - 1,
        current_step,
        current_step + 1
    ):
        if pyotp.TOTP(secret).verify(
            data.code,
            for_time=step * 30,
            valid_window=0
        ):
            valid_step = step
            break

    if valid_step is None:
        db.rollback()
        attempt_limits.hit(confirm_key, TOTP_CONFIRM_WINDOW_SECONDS)

        raise HTTPException(
            status_code=401,
            detail="Invalid or expired OTP"
        )

    attempt_limits.reset(confirm_key)
    method.is_enabled = True
    method.last_used_step = valid_step

    db.add(AuditLog(
        user_id=user.id,
        event_type="TOTP_ENABLED",
        description="TOTP MFA successfully enabled",
        source_ip=_lab_client_ip(request),
        severity="INFO"
    ))

    db.commit()

    return {
        "status": "success",
        "message": "TOTP authentication enabled successfully"
    }


# --------------------------------------------------
# CHALLENGE-BOUND TOTP LOGIN VERIFICATION
# --------------------------------------------------

@router.post("/verify")
def verify_totp_login(
    data: TOTPLoginVerificationRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db)
):
    client_ip = _lab_client_ip(request)

    # --------------------------------------------------
    # RETRIEVE LOGIN CHALLENGE
    # --------------------------------------------------

    challenge = get_login_challenge(data.challenge_id)

    if not challenge:
        raise HTTPException(
            status_code=410,
            detail="Login challenge is invalid, expired or already consumed"
        )

    user = db.query(User).filter(
        User.id == challenge["user_id"],
        User.is_active.is_(True)
    ).first()

    if not user or user.username != challenge["username"]:
        raise HTTPException(
            status_code=401,
            detail="Invalid login challenge"
        )

    # --------------------------------------------------
    # CHECK ALLOWED MFA METHOD
    # --------------------------------------------------

    if "TOTP" not in challenge.get("allowed_methods", []):
        raise HTTPException(
            status_code=403,
            detail="TOTP is not allowed for this login challenge"
        )

    # --------------------------------------------------
    # BRUTE-FORCE LIMITS (checked before any code comparison)
    # --------------------------------------------------

    challenge_fail_key = f"totp_fail:challenge:{data.challenge_id}"
    user_fail_key = f"totp_fail:user:{user.id}"

    if attempt_limits.count(user_fail_key) >= TOTP_MAX_FAILURES_PER_USER:
        delete_login_challenge(data.challenge_id)
        raise HTTPException(
            status_code=429,
            detail="Too many invalid codes. Sign in again later."
        )

    # --------------------------------------------------
    # RETRIEVE ENABLED TOTP METHOD
    # --------------------------------------------------

    method = db.query(MFAMethod).filter(
        MFAMethod.user_id == user.id,
        MFAMethod.method_type == "TOTP",
        MFAMethod.is_enabled.is_(True)
    ).with_for_update().first()

    if not method:
        raise HTTPException(
            status_code=403,
            detail="TOTP is not enabled for this account"
        )

    secret = decrypt_secret(
        method.secret_encrypted
    )

    current_step = get_current_totp_step()
    valid_step = None

    for step in (
        current_step - 1,
        current_step,
        current_step + 1
    ):
        if pyotp.TOTP(secret).verify(
            data.code,
            for_time=step * 30,
            valid_window=0
        ):
            valid_step = step
            break

    # --------------------------------------------------
    # TOTP VALIDATION AND REPLAY PROTECTION
    # --------------------------------------------------

    if (
        valid_step is None
        or (
            method.last_used_step is not None
            and valid_step <= method.last_used_step
        )
    ):
        db.add(LoginAttempt(
            user_id=user.id,
            username=user.username,
            source_ip=client_ip,
            risk_score=challenge["risk_score"],
            risk_level=challenge["risk_level"],
            decision="DENY",
            authentication_method="TOTP",
            success=False
        ))

        challenge_failures = attempt_limits.hit(
            challenge_fail_key, 300
        )
        attempt_limits.hit(user_fail_key, TOTP_USER_WINDOW_SECONDS)

        locked = challenge_failures >= TOTP_MAX_FAILURES_PER_CHALLENGE

        db.add(AuditLog(
            user_id=user.id,
            event_type="TOTP_VERIFICATION_FAILED",
            description="Invalid, expired or reused TOTP",
            source_ip=client_ip,
            severity="WARNING",
            correlation_id=challenge.get("correlation_id"),
            details={
                "failures_on_challenge": challenge_failures,
                "challenge_burned": locked,
            }
        ))

        if locked:
            # Burn the login transaction: the attacker must re-enter the
            # password (and be re-scored) to get another 5 guesses.
            delete_login_challenge(data.challenge_id)
            db.add(AuditLog(
                user_id=user.id,
                event_type="TOTP_CHALLENGE_LOCKED",
                description="Login challenge cancelled after repeated invalid TOTP codes",
                source_ip=client_ip,
                severity="CRITICAL",
                details={"failures_on_challenge": challenge_failures}
            ))

        db.commit()

        if locked:
            raise HTTPException(
                status_code=429,
                detail="Too many invalid codes. Sign in again."
            )

        raise HTTPException(
            status_code=401,
            detail="Invalid, expired or already used OTP"
        )

    # --------------------------------------------------
    # ATOMICALLY CONSUME LOGIN CHALLENGE
    # --------------------------------------------------

    consumed_challenge = consume_login_challenge(
        data.challenge_id,
        user.id
    )

    if not consumed_challenge:
        db.rollback()

        raise HTTPException(
            status_code=409,
            detail="Login challenge expired, consumed or invalid"
        )

    # --------------------------------------------------
    # COMPLETE MFA
    # --------------------------------------------------

    method.last_used_step = valid_step
    attempt_limits.reset(challenge_fail_key)
    attempt_limits.reset(user_fail_key)


    db.add(AuditLog(
        user_id=user.id,
        event_type="TOTP_VERIFIED",
        description="Password and TOTP verified successfully",
        source_ip=client_ip,
        severity="INFO",
        correlation_id=challenge.get("correlation_id"),
    ))

    db.commit()

    # --------------------------------------------------
    # ISSUE AUTHENTICATED SESSION
    # --------------------------------------------------

    try:
        session_result = issue_authenticated_session(
            db=db,
            user=user,
            response=response,
            authentication_method="PASSWORD_TOTP",
            source_ip=client_ip,
            risk_score=challenge["risk_score"],
            risk_level=challenge["risk_level"],
            request=request,
            context=consumed_challenge,
            login_challenge_id=data.challenge_id,
        )
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail="Session issuance failed. Please start a new login."
        )

    return {
        "status": "success",
        "message": "Password and TOTP verified successfully",
        "next_step": "AUTHENTICATED",
        "session": session_result,
        "user": {
            "id": user.id,
            "username": user.username,
            "role": user.role
        }
    }


# --------------------------------------------------
# TOTP DISABLE / REVOKE
# --------------------------------------------------

@router.post("/disable")
def disable_totp(
    data: TOTPDisableRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    """
    Remove TOTP from the account. Requires an MFA-verified session and the
    password (see enrollment_guard). The encrypted secret is deleted.
    """

    user = authorize_factor_change(
        request, db, data.username, data.password, "TOTP_DISABLE"
    )

    method = db.query(MFAMethod).filter(
        MFAMethod.user_id == user.id,
        MFAMethod.method_type == "TOTP"
    ).first()

    if not method:
        raise HTTPException(status_code=404, detail="TOTP is not enrolled")

    if (
        method.is_enabled
        and (user.role or "").lower() in PRIVILEGED_ROLES
        and enabled_factor_count(db, user.id) <= 1
    ):
        raise HTTPException(
            status_code=409,
            detail="Privileged accounts must keep at least one factor"
        )

    db.delete(method)
    db.add(AuditLog(
        user_id=user.id,
        event_type="TOTP_DISABLED",
        description="TOTP removed and its encrypted secret deleted",
        source_ip=_lab_client_ip(request),
        severity="WARNING"
    ))
    db.commit()

    return {"status": "success", "message": "TOTP disabled"}
