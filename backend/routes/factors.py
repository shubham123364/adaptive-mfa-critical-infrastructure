"""
Factor management for the signed-in user.

  GET  /mfa/methods                list the caller's factors (no secrets)
  POST /mfa/methods/{id}/revoke    remove one factor (e.g. a lost passkey)

Revocation follows the enrollment rule in backend/auth/enrollment_guard.py:
an MFA-verified session plus the password.
"""

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.auth.client_context import get_client_ip as _lab_client_ip
from backend.auth.enrollment_guard import authorize_factor_change, enabled_factor_count
from backend.auth.session_service import get_current_session
from backend.config import PRIVILEGED_ROLES
from backend.database import get_db
from backend.models import AuditLog, MFAMethod, UserSession

router = APIRouter(prefix="/mfa/methods", tags=["Factor management"])


class RevokeRequest(BaseModel):
    password: str = Field(min_length=1, max_length=128)


def method_view(method: MFAMethod) -> dict:
    return {
        "id": method.id,
        "method_type": method.method_type,
        "enabled": bool(method.is_enabled),
        "created_at": method.created_at.isoformat() if method.created_at else None,
        "last_used_at": method.last_used_at.isoformat() if method.last_used_at else None,
        "device_name": method.device_name,
        "credential_id_prefix": method.credential_id[:12] if method.credential_id else None,
        "sign_count": method.sign_count if method.method_type == "WEBAUTHN" else None,
    }


@router.get("")
def list_methods(
    current: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    rows = db.query(MFAMethod).filter(
        MFAMethod.user_id == current.user_id
    ).order_by(MFAMethod.created_at.asc()).all()
    return {"methods": [method_view(m) for m in rows]}


@router.post("/{method_id}/revoke")
def revoke_method(
    method_id: int,
    data: RevokeRequest,
    request: Request,
    current: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    user = authorize_factor_change(
        request, db, current.user.username, data.password, "FACTOR_REVOKE"
    )

    method = db.query(MFAMethod).filter(
        MFAMethod.id == method_id,
        MFAMethod.user_id == user.id,
    ).first()

    if method is None:
        raise HTTPException(status_code=404, detail="Factor not found")

    if (
        method.is_enabled
        and (user.role or "").lower() in PRIVILEGED_ROLES
        and enabled_factor_count(db, user.id) <= 1
    ):
        raise HTTPException(status_code=409, detail="Privileged accounts must keep at least one factor")

    db.add(AuditLog(
        user_id=user.id,
        event_type=f"{method.method_type}_REVOKED",
        description=f"{method.method_type} factor revoked by the account owner",
        source_ip=_lab_client_ip(request),
        severity="WARNING",
        details={"method_id": method.id},
    ))
    db.delete(method)
    db.commit()

    return {"status": "success", "message": f"{method.method_type} factor revoked"}
