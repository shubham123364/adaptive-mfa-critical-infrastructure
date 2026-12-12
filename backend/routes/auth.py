
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from backend.database import get_db
from backend.models import User, LoginAttempt, AuditLog, MFAMethod
from backend.schemas import UserRegister, UserLogin
from backend.auth.password import hash_password, verify_password

import hashlib
import uuid
from datetime import datetime, timedelta, timezone

from backend.models import RiskEvaluation, AuthenticationTransaction
from backend.risk_engine.evaluator import (
    evaluate_login_risk,
    FAIL_WINDOW_SECONDS,
    BURST_WINDOW_SECONDS,
)
from backend.risk_engine.geolocation import get_ip_geolocation
from backend.risk_engine.policy import decide
from backend.auth.login_challenges import create_login_challenge, CHALLENGE_TTL_SECONDS
from backend.auth.session_service import issue_authenticated_session
from backend.auth.device_trust import device_hash_from_request
from backend.auth.client_context import get_client_ip as resolve_client_ip, lab_context_used
from backend.auth import attempt_limits, login_throttle
from backend.auth.correlation import current_correlation_id
from backend.config import BASELINE_METHOD, PRIVILEGED_ROLES


router = APIRouter(
    prefix="/auth",
    tags=["Authentication"]
)


# --------------------------------------------------
# CLIENT IP EXTRACTION
# --------------------------------------------------

def get_client_ip(request: Request) -> str | None:
    """
    Client IP for risk evaluation.

    Forwarded headers are not trusted. In LAB_MODE only, X-Lab-Client-IP
    simulates a fixture address (see backend/auth/client_context.py).
    """
    return resolve_client_ip(request)


# --------------------------------------------------
# EMPLOYEE REGISTRATION
# --------------------------------------------------

@router.post("/register", status_code=201)
def register_user(
    user_data: UserRegister,
    request: Request,
    db: Session = Depends(get_db)
):
    if not login_throttle.registration_allowed(get_client_ip(request)):
        raise HTTPException(
            status_code=429,
            detail="Too many registrations from this address. Try again later.",
            headers={"Retry-After": "3600"},
        )

    existing_user = db.query(User).filter(
        (User.username == user_data.username) |
        (User.email == str(user_data.email))
    ).first()

    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="Username or email already registered"
        )

    new_user = User(
        username=user_data.username,
        email=str(user_data.email),
        password_hash=hash_password(user_data.password),
        role="employee",
        is_active=True
    )

    try:
        db.add(new_user)
        db.flush()

        db.add(AuditLog(
            user_id=new_user.id,
            event_type="USER_REGISTERED",
            description="New employee account registered",
            severity="INFO",
            details={"role": new_user.role}
        ))

        db.commit()
        db.refresh(new_user)

    except IntegrityError:
        db.rollback()

        raise HTTPException(
            status_code=409,
            detail="Username or email already registered"
        )

    return {
        "status": "success",
        "message": "Employee registered successfully",
        "user": {
            "id": new_user.id,
            "username": new_user.username,
            "email": new_user.email,
            "role": new_user.role
        }
    }


# --------------------------------------------------
# EMPLOYEE LOGIN
# --------------------------------------------------

AUDIT_FOR_ACTION = {
    "DENY": ("LOGIN_BLOCKED_BY_RISK", "CRITICAL"),
    "STEP_UP": ("RISK_STEP_UP_REQUIRED", "WARNING"),
    "ALLOW": ("PASSWORD_VERIFIED", "INFO"),
}


@router.post("/login")
def login_user(
    credentials: UserLogin,
    request: Request,
    response: Response,
    db: Session = Depends(get_db)
):
    correlation_id = current_correlation_id() or str(uuid.uuid4())
    client_ip = get_client_ip(request)

    # --------------------------------------------------
    # THROTTLING: an active lock stops the attempt before the
    # password is checked, so a lucky guess during a lock reveals nothing.
    # --------------------------------------------------

    lock = login_throttle.check(credentials.username, client_ip)
    if lock.locked:
        db.add(LoginAttempt(
            user_id=None,
            username=None,
            source_ip=client_ip,
            risk_score=0,
            risk_level="N/A",
            decision="THROTTLED",
            authentication_method="PASSWORD",
            success=False,
            correlation_id=correlation_id,
        ))
        db.add(AuditLog(
            user_id=None,
            event_type="LOGIN_THROTTLED",
            description=f"Login attempt rejected: {lock.scope} temporarily locked",
            severity="WARNING",
            correlation_id=correlation_id,
            details={"scope": lock.scope, "retry_after_seconds": lock.retry_after},
            source_ip=client_ip,
        ))
        db.commit()
        raise HTTPException(
            status_code=429,
            detail={
                "message": "Too many failed attempts. Try again later.",
                "scope": lock.scope,
                "retry_after_seconds": lock.retry_after,
                "correlation_id": correlation_id,
            },
            headers={"Retry-After": str(lock.retry_after)},
        )

    # --------------------------------------------------
    # CONTEXT: GEOLOCATION (fixtures, then optional ipinfo)
    # --------------------------------------------------

    location = None

    if client_ip:
        try:
            location = get_ip_geolocation(client_ip)
        except Exception:
            location = None

    country_code = location["country_code"] if location else None
    latitude = location["latitude"] if location else None
    longitude = location["longitude"] if location else None

    # --------------------------------------------------
    # PASSWORD VERIFICATION
    # --------------------------------------------------

    user = db.query(User).filter(
        User.username == credentials.username
    ).first()

    valid_password = False

    if user:
        valid_password = verify_password(
            credentials.password,
            user.password_hash
        )

    if not user or not valid_password or not user.is_active:

        # Shared counters feed the frequency factor of later evaluations.
        if user:
            attempt_limits.hit(f"login_fail:user:{user.id}", FAIL_WINDOW_SECONDS)
        if client_ip:
            attempt_limits.hit(f"login_fail:ip:{client_ip}", FAIL_WINDOW_SECONDS)

        outcome = login_throttle.record_failure(credentials.username, client_ip)
        if outcome.lock_started:
            db.add(AuditLog(
                user_id=user.id if user and outcome.scope == "username" else None,
                event_type=("ACCOUNT_TEMPORARILY_LOCKED" if outcome.scope == "username"
                            else "SOURCE_IP_TEMPORARILY_LOCKED"),
                description=(f"{outcome.scope} locked for {outcome.lock_seconds}s "
                             f"after repeated failed passwords"),
                severity="CRITICAL",
                correlation_id=correlation_id,
                details={
                    "scope": outcome.scope,
                    "lock_seconds": outcome.lock_seconds,
                    "lock_level": outcome.lock_level,
                    "known_user": bool(user),
                },
                source_ip=client_ip,
            ))

        db.add(LoginAttempt(
            user_id=user.id if user else None,
            username=credentials.username if user else None,
            source_ip=client_ip,
            country_code=country_code,
            latitude=latitude,
            longitude=longitude,
            risk_score=0,
            risk_level="N/A",
            decision="DENY",
            authentication_method="PASSWORD",
            success=False,
            correlation_id=correlation_id,
        ))

        db.add(AuditLog(
            user_id=user.id if user else None,
            event_type="LOGIN_FAILED",
            description="Invalid credentials or inactive account",
            severity="WARNING",
            correlation_id=correlation_id,
            details={
                # Username is recorded only when it matches an account,
                # so passwords typed into the username field are not logged.
                "username": user.username if user else None,
                "known_user": bool(user),
            },
            source_ip=client_ip
        ))

        db.commit()

        raise HTTPException(
            status_code=401,
            detail="Invalid username or password"
        )

    attempt_limits.hit(f"login_req:user:{user.id}", BURST_WINDOW_SECONDS)

    # --------------------------------------------------
    # ADAPTIVE RISK EVALUATION (all five factors)
    # --------------------------------------------------

    device_hash = device_hash_from_request(request)

    try:
        risk_result = evaluate_login_risk(
            db=db,
            user=user,
            source_ip=client_ip,
            device_identifier_hash=device_hash,
            current_latitude=latitude,
            current_longitude=longitude,
            country_code=country_code,
        )

    except Exception:
        db.rollback()

        raise HTTPException(
            status_code=503,
            detail="Authentication risk evaluation unavailable"
        )

    # --------------------------------------------------
    # ADAPTIVE POLICY DECISION
    # --------------------------------------------------

    enabled_methods = (
        db.query(MFAMethod.method_type)
        .filter(
            MFAMethod.user_id == user.id,
            MFAMethod.is_enabled.is_(True)
        )
        .distinct()
        .all()
    )

    supported_methods = {"TOTP", "WEBAUTHN", "PUSH"}

    enrolled_methods = sorted({
        method_type.strip().upper()
        for (method_type,) in enabled_methods
        if method_type and method_type.strip().upper() in supported_methods
    })

    policy = decide(risk_result, user.role, enrolled_methods, BASELINE_METHOD)
    privileged = policy.privileged
    risk_level = risk_result.band
    decision = policy.legacy_decision
    device_factor = risk_result.factor("device")
    device_status = device_factor.status if device_factor else None

    # --------------------------------------------------
    # RECORD THE EVALUATION
    # --------------------------------------------------

    evaluation = RiskEvaluation(
        correlation_id=correlation_id,
        user_id=user.id,
        username=user.username,
        source_ip=client_ip,
        country_code=country_code,
        device_status=device_status,
        score=risk_result.score,
        band=risk_result.band,
        factors=[f.as_dict() for f in risk_result.factors],
        reasons=risk_result.reasons,
        policy_action=policy.action,
        required_auth=policy.required,
        allowed_methods=policy.allowed_methods,
        rules_applied=policy.rules_applied,
        latency_ms=risk_result.latency_ms,
    )
    db.add(evaluation)
    db.flush()

    audit_event, audit_severity = AUDIT_FOR_ACTION[policy.action]

    db.add(AuditLog(
        user_id=user.id,
        event_type=audit_event,
        description="Adaptive risk evaluation completed",
        severity=audit_severity,
        correlation_id=correlation_id,
        details={
            "risk_evaluation_id": evaluation.id,
            "risk_score": risk_result.score,
            "risk_level": risk_level,
            "contributions": risk_result.contributions(),
            "factor_status": {f.factor: f.status for f in risk_result.factors},
            "decision": policy.action,
            "required": policy.required,
            "allowed_methods": policy.allowed_methods,
            "rules_applied": policy.rules_applied,
            "reasons": risk_result.reasons + policy.reasons,
            "country_code": country_code,
            "lab_context": lab_context_used(request),
        },
        source_ip=client_ip
    ))

    risk_payload = risk_result.as_dict()
    policy_payload = {**policy.as_dict(), "baseline_method": BASELINE_METHOD}
    geolocation = {
        "country_code": country_code,
        "latitude": latitude,
        "longitude": longitude,
        "label": location.get("label") if location else None,
    }
    user_payload = {"id": user.id, "username": user.username, "role": user.role}
    login_context = {
        "correlation_id": correlation_id,
        "risk_evaluation_id": evaluation.id,
        "country_code": country_code,
        "latitude": latitude,
        "longitude": longitude,
        "device_status": device_status,
    }

    # --------------------------------------------------
    # HIGH RISK / MANDATORY DENY: NO SESSION, NO CHALLENGE
    # --------------------------------------------------

    if policy.action == "DENY":
        db.add(LoginAttempt(
            user_id=user.id,
            username=user.username,
            source_ip=client_ip,
            country_code=country_code,
            latitude=latitude,
            longitude=longitude,
            risk_score=risk_result.score,
            risk_level=risk_level,
            decision="DENY",
            authentication_method="PASSWORD",
            success=False,
            correlation_id=correlation_id,
            device_status=device_status,
        ))
        db.commit()

        raise HTTPException(
            status_code=403,
            detail={
                "message": "Login blocked by adaptive risk engine",
                "risk_score": risk_result.score,
                "risk_level": risk_level,
                "decision": "DENY",
                "reasons": risk_result.reasons + policy.reasons,
                "risk": risk_payload,
                "policy": policy_payload,
                "correlation_id": correlation_id,
            }
        )

    # --------------------------------------------------
    # LOW RISK, NON-PRIVILEGED: PASSWORD-ONLY BASELINE
    # --------------------------------------------------

    if policy.required == "PASSWORD":
        try:
            session_result = issue_authenticated_session(
                db=db,
                user=user,
                response=response,
                authentication_method="PASSWORD",
                source_ip=client_ip,
                risk_score=risk_result.score,
                risk_level=risk_level,
                request=request,
                context=login_context,
            )
        except Exception:
            db.rollback()
            raise HTTPException(
                status_code=503,
                detail="Session issuance failed. Please try again."
            )

        return {
            "status": "success",
            "message": "Password verified; low-risk login allowed by baseline policy",
            "risk_score": risk_result.score,
            "risk_level": risk_level,
            "decision": decision,
            "reasons": risk_result.reasons,
            "risk": risk_payload,
            "policy": policy_payload,
            "geolocation": geolocation,
            "correlation_id": correlation_id,
            "next_step": "AUTHENTICATED",
            "session": session_result,
            "user": user_payload,
        }

    # --------------------------------------------------
    # A FACTOR IS REQUIRED
    # --------------------------------------------------

    db.add(LoginAttempt(
        user_id=user.id,
        username=user.username,
        source_ip=client_ip,
        country_code=country_code,
        latitude=latitude,
        longitude=longitude,
        risk_score=risk_result.score,
        risk_level=risk_level,
        decision=decision,
        authentication_method="PASSWORD",
        success=False,          # becomes a success only when the factor completes
        correlation_id=correlation_id,
        device_status=device_status,
    ))

    allowed_methods = policy.allowed_methods

    # Fail closed if no acceptable factor is enrolled.
    if not allowed_methods:
        db.add(AuditLog(
            user_id=user.id,
            event_type="LOGIN_BLOCKED_NO_MFA",
            description="No enrolled factor satisfies the policy",
            source_ip=client_ip,
            severity="WARNING",
            correlation_id=correlation_id,
            details={"required": policy.required, "enrolled": enrolled_methods},
        ))
        db.commit()

        raise HTTPException(
            status_code=403,
            detail=(
                "No enabled MFA method is available. Enroll an MFA method before logging in."
                if not enrolled_methods else
                "This login requires a stronger factor than the ones enrolled."
            )
        )

    next_step = "STEP_UP_MFA_REQUIRED" if policy.action == "STEP_UP" else "MFA_REQUIRED"

    try:
        challenge = create_login_challenge(
            user_id=user.id,
            username=user.username,
            risk_score=risk_result.score,
            risk_level=risk_level,
            decision=decision,
            source_ip=client_ip,
            allowed_methods=allowed_methods,
            extra={**login_context, "required": policy.required},
        )

    except Exception:
        db.add(AuditLog(
            user_id=user.id,
            event_type="LOGIN_CHALLENGE_CREATION_FAILED",
            description="Redis login challenge could not be created",
            source_ip=client_ip,
            severity="ERROR",
            correlation_id=correlation_id,
        ))
        db.commit()

        raise HTTPException(
            status_code=503,
            detail="Authentication challenge service unavailable"
        )

    db.add(AuthenticationTransaction(
        challenge_digest=hashlib.sha256(challenge["challenge_id"].encode()).hexdigest(),
        correlation_id=correlation_id,
        user_id=user.id,
        risk_evaluation_id=evaluation.id,
        required_auth=policy.required,
        allowed_methods=allowed_methods,
        status="pending",
        expires_at=datetime.now(timezone.utc) + timedelta(seconds=CHALLENGE_TTL_SECONDS),
    ))
    db.commit()

    return {
        "status": "success",
        "message": "Password verified; additional authentication required",
        "risk_score": risk_result.score,
        "risk_level": risk_level,
        "decision": decision,
        "reasons": risk_result.reasons,
        "risk": risk_payload,
        "policy": policy_payload,
        "geolocation": geolocation,
        "correlation_id": correlation_id,
        "next_step": next_step,
        "challenge": challenge,
        "user": user_payload,
    }
