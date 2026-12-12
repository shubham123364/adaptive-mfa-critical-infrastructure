"""
Trusted device management for the signed-in user.

  GET  /devices               list the caller's devices
  POST /devices/{id}/revoke   revoke one (next login from it scores "revoked")
"""

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from backend.auth.client_context import get_client_ip as _lab_client_ip
from backend.auth.device_trust import device_hash_from_request, device_view, revoke_device
from backend.auth.session_service import get_current_session
from backend.database import get_db
from backend.models import TrustedDevice, UserSession

router = APIRouter(prefix="/devices", tags=["Device trust"])


@router.get("")
def list_devices(
    request: Request,
    current: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    rows = db.query(TrustedDevice).filter(
        TrustedDevice.user_id == current.user_id
    ).order_by(TrustedDevice.created_at.desc()).all()
    current_hash = device_hash_from_request(request)
    return {"devices": [device_view(d, current_hash) for d in rows]}


@router.post("/{device_id}/revoke")
def revoke(
    device_id: int,
    request: Request,
    current: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    device = db.query(TrustedDevice).filter(
        TrustedDevice.id == device_id,
        TrustedDevice.user_id == current.user_id,
    ).first()
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    if not revoke_device(db, device, _lab_client_ip(request)):
        raise HTTPException(status_code=409, detail="Device already revoked")
    db.commit()
    return {"status": "success", "message": "Device revoked"}
