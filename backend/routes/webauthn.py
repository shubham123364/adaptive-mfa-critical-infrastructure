
import json
import base64


from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    Response,
)

from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.auth.client_context import get_client_ip as _lab_client_ip
from backend.database import get_db

from backend.models import (
    User,
    MFAMethod,
    AuditLog,
    LoginAttempt,
)

from backend.auth.password import verify_password

from backend.auth.webauthn_service import (
    generate_registration_challenge,
    verify_registration,
    generate_authentication_challenge,
    verify_authentication,
)

from backend.auth.webauthn_challenges import (
    store_registration_challenge,
    consume_registration_challenge,
    store_authentication_challenge,
    consume_authentication_challenge,
)

from backend.auth.login_challenges import (
    get_login_challenge,
    consume_login_challenge,
)

from backend.auth.enrollment_guard import authorize_factor_change
from backend.auth.session_service import (
    issue_authenticated_session,
    require_active_session,
    logout_current_session,
)

from webauthn.helpers import options_to_json
from webauthn.helpers.structs import PublicKeyCredentialDescriptor
from datetime import datetime, timezone


# ==========================================
# ROUTER CONFIGURATION
# ==========================================

router = APIRouter(
    prefix="/mfa/webauthn",
    tags=["WebAuthn Passkeys"],
)


# ==========================================
# REQUEST SCHEMAS
# ==========================================

class RegistrationRequest(BaseModel):
    username: str
    password: str


class RegistrationVerifyRequest(BaseModel):
    username: str
    password: str
    credential: dict


class AuthenticationOptionsRequest(BaseModel):
    username: str
    challenge_id: str


class AuthenticationVerifyRequest(BaseModel):
    username: str
    challenge_id: str
    credential: dict


# ==========================================
# COMMON HELPERS
# ==========================================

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
            detail="Invalid credentials",
        )

    return user


def get_client_ip(request: Request):
    return _lab_client_ip(request) or "unknown"


def record_failed_passkey_login(
    db,
    user,
    username,
    client_ip,
):
    db.add(LoginAttempt(
        user_id=user.id if user else None,
        username=username,
        source_ip=client_ip,
        risk_score=0,
        risk_level="UNKNOWN",
        decision="DENY",
        authentication_method="WEBAUTHN",
        success=False,
    ))

    db.add(AuditLog(
        user_id=user.id if user else None,
        event_type="WEBAUTHN_LOGIN_FAILED",
        description="WebAuthn authentication failed",
        source_ip=client_ip,
        severity="WARNING",
    ))

    db.commit()


def decode_credential_id(raw_id: str) -> bytes:

    padding = "=" * (-len(raw_id) % 4)

    return base64.urlsafe_b64decode(
        raw_id + padding
    )


def validate_login_challenge(
    challenge_id: str,
    user: User,
):
    """
    Check that the Phase 8 login challenge belongs
    to this user and permits WebAuthn authentication.
    """

    login_challenge = get_login_challenge(challenge_id)

    if not login_challenge:
        raise HTTPException(
            status_code=410,
            detail="Login challenge missing or expired",
        )

    if login_challenge.get("user_id") != user.id:
        raise HTTPException(
            status_code=403,
            detail="Login challenge does not belong to this user",
        )

    if login_challenge.get("status") != "pending":
        raise HTTPException(
            status_code=410,
            detail="Login challenge is no longer pending",
        )

    allowed_methods = login_challenge.get(
        "allowed_methods",
        [],
    )

    if "WEBAUTHN" not in allowed_methods:
        raise HTTPException(
            status_code=403,
            detail="WebAuthn is not an allowed authentication method",
        )

    return login_challenge


def get_current_session_user(
    request: Request,
    db: Session = Depends(get_db),
):
    """
    Validate the session cookie against the database.

    Kept for backward compatibility; delegates to the shared
    session service used by /auth/me.
    """

    return require_active_session(request, db).user


# ==========================================
# PASSKEY REGISTRATION OPTIONS
# ==========================================

@router.post("/register/options")
def registration_options(
    data: RegistrationRequest,
    request: Request,
    db: Session = Depends(get_db),
):

    user = authorize_factor_change(
        request, db, data.username, data.password, "WEBAUTHN_REGISTER",
    )

    # Exclude credentials already registered so the same authenticator
    # is not enrolled twice.
    existing = db.query(MFAMethod).filter(
        MFAMethod.user_id == user.id,
        MFAMethod.method_type == "WEBAUTHN",
        MFAMethod.credential_id.isnot(None),
    ).all()

    options = generate_registration_challenge(
        username=user.username,
        user_id=user.id,
        existing_credentials=[
            PublicKeyCredentialDescriptor(id=bytes.fromhex(m.credential_id))
            for m in existing
        ],
    )

    store_registration_challenge(
        user.id,
        options.challenge,
    )

    return json.loads(
        options_to_json(options)
    )


# ==========================================
# PASSKEY REGISTRATION VERIFICATION
# ==========================================

@router.post("/register/verify")
def registration_verify(
    data: RegistrationVerifyRequest,
    request: Request,
    db: Session = Depends(get_db),
):

    user = authorize_factor_change(
        request, db, data.username, data.password, "WEBAUTHN_REGISTER",
    )

    stored = consume_registration_challenge(
        user.id
    )

    if not stored:
        raise HTTPException(
            status_code=400,
            detail="Registration challenge missing or expired",
        )

    expected_challenge = bytes.fromhex(
        stored["challenge"]
    )

    try:

        verification = verify_registration(
            credential_response=data.credential,
            expected_challenge=expected_challenge,
        )

    except Exception:

        raise HTTPException(
            status_code=400,
            detail="WebAuthn registration verification failed",
        )

    credential_id = verification.credential_id.hex()

    existing = db.query(MFAMethod).filter(
        MFAMethod.credential_id == credential_id
    ).first()

    if existing:
        raise HTTPException(
            status_code=409,
            detail="Credential already registered",
        )

    transports = (data.credential.get("response") or {}).get("transports")

    method = MFAMethod(
        user_id=user.id,
        method_type="WEBAUTHN",
        credential_id=credential_id,
        public_key=verification.credential_public_key.hex(),
        sign_count=verification.sign_count,
        credential_transports=transports if isinstance(transports, list) else None,
        is_enabled=True,
    )

    db.add(method)

    db.add(AuditLog(
        user_id=user.id,
        event_type="WEBAUTHN_REGISTERED",
        description="WebAuthn credential registered",
        source_ip=get_client_ip(request),
        severity="INFO",
        details={"credential_id_prefix": credential_id[:12]},
    ))

    db.commit()

    return {
        "status": "success",
        "message": "Passkey registered successfully",
    }


# ==========================================
# PASSKEY AUTHENTICATION OPTIONS
# ==========================================

@router.post("/login/options")
def authentication_options(
    data: AuthenticationOptionsRequest,
    db: Session = Depends(get_db),
):

    user = db.query(User).filter(
        User.username == data.username,
        User.is_active == True,
    ).first()

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Unable to start passkey authentication",
        )

    # Validate the Phase 8 login challenge.
    validate_login_challenge(
        data.challenge_id,
        user,
    )

    methods = db.query(MFAMethod).filter(
        MFAMethod.user_id == user.id,
        MFAMethod.method_type == "WEBAUTHN",
        MFAMethod.is_enabled == True,
    ).all()

    if not methods:
        raise HTTPException(
            status_code=400,
            detail="No enabled passkeys registered",
        )

    credential_ids = [
        method.credential_id
        for method in methods
        if method.credential_id
    ]

    if not credential_ids:
        raise HTTPException(
            status_code=400,
            detail="No usable passkeys registered",
        )

    options = generate_authentication_challenge(
        credential_ids=credential_ids
    )

    # Bind the WebAuthn challenge to this login attempt.
    store_authentication_challenge(
        user.id,
        options.challenge,
        data.challenge_id,
    )

    return json.loads(
        options_to_json(options)
    )


# ==========================================
# PASSKEY AUTHENTICATION VERIFICATION
# ==========================================

@router.post("/login/verify")
def authentication_verify(
    data: AuthenticationVerifyRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):

    client_ip = get_client_ip(request)

    user = db.query(User).filter(
        User.username == data.username
    ).first()

    if not user or not user.is_active:

        record_failed_passkey_login(
            db,
            user,
            data.username,
            client_ip,
        )

        raise HTTPException(
            status_code=401,
            detail="Passkey authentication failed",
        )

    # Validate the login challenge before using its
    # associated WebAuthn assertion challenge.
    login_challenge = validate_login_challenge(
        data.challenge_id,
        user,
    )

    # Consume the WebAuthn challenge exactly once.
    stored = consume_authentication_challenge(
        user.id,
        data.challenge_id,
    )

    if not stored:

        record_failed_passkey_login(
            db,
            user,
            data.username,
            client_ip,
        )

        raise HTTPException(
            status_code=400,
            detail="Authentication challenge missing, expired or already used",
        )

    expected_challenge = bytes.fromhex(
        stored["challenge"]
    )

    raw_id = data.credential.get("rawId")

    if not raw_id:

        record_failed_passkey_login(
            db,
            user,
            data.username,
            client_ip,
        )

        raise HTTPException(
            status_code=400,
            detail="Missing credential ID",
        )

    try:

        credential_id = decode_credential_id(
            raw_id
        ).hex()

    except Exception:

        record_failed_passkey_login(
            db,
            user,
            data.username,
            client_ip,
        )

        raise HTTPException(
            status_code=400,
            detail="Invalid credential ID",
        )

    method = db.query(MFAMethod).filter(
        MFAMethod.user_id == user.id,
        MFAMethod.credential_id == credential_id,
        MFAMethod.method_type == "WEBAUTHN",
        MFAMethod.is_enabled == True,
    ).with_for_update().first()

    if not method:

        record_failed_passkey_login(
            db,
            user,
            data.username,
            client_ip,
        )

        raise HTTPException(
            status_code=401,
            detail="Passkey authentication failed",
        )

    # Verify the signed WebAuthn assertion.
    try:

        verification = verify_authentication(
            credential_response=data.credential,
            expected_challenge=expected_challenge,
            stored_public_key=method.public_key,
            stored_sign_count=method.sign_count,
        )

    except Exception:

        record_failed_passkey_login(
            db,
            user,
            data.username,
            client_ip,
        )

        raise HTTPException(
            status_code=401,
            detail="Passkey authentication failed",
        )

    # Atomically consume the Phase 8 login challenge.
    # This prevents the same login challenge from
    # issuing multiple authenticated sessions.
    consumed_login_challenge = consume_login_challenge(
        data.challenge_id,
        user.id,
    )

    if not consumed_login_challenge:

        db.rollback()

        record_failed_passkey_login(
            db,
            user,
            data.username,
            client_ip,
        )

        raise HTTPException(
            status_code=410,
            detail="Login challenge expired, invalid or already used",
        )

    # Update the authenticator signature counter.
    method.sign_count = verification.new_sign_count
    method.last_used_at = datetime.now(timezone.utc)

    risk_score = int(
        login_challenge.get("risk_score", 0)
    )

    risk_level = str(
        login_challenge.get("risk_level", "LOW")
    )

    # Issue the authenticated session through the
    # shared Phase 8 session service.
    try:

        result = issue_authenticated_session(
            db=db,
            user=user,
            response=response,
            authentication_method="WEBAUTHN",
            source_ip=client_ip,
            risk_score=risk_score,
            risk_level=risk_level,
            request=request,
            context=consumed_login_challenge,
            login_challenge_id=data.challenge_id,
        )

    except Exception:

        db.rollback()

        raise HTTPException(
            status_code=500,
            detail="Unable to create authenticated session",
        )

    return result


# ==========================================
# SESSION VALIDATION (legacy path, kept for the existing frontend)
# Canonical endpoints: GET /auth/me, POST /auth/logout
# ==========================================

@router.get("/session")
def verify_session(
    current_user: User = Depends(
        get_current_session_user
    ),
):

    return {
        "status": "authenticated",
        "message": "Valid session",
        "user": {
            "id": current_user.id,
            "username": current_user.username,
            "role": current_user.role,
        },
    }


# ==========================================
# LOGOUT / SESSION REVOCATION (legacy path)
# ==========================================

@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):

    logout_current_session(
        request,
        response,
        db,
        source_ip=get_client_ip(request),
    )

    return {
        "status": "success",
        "message": "Logged out successfully",
    }
