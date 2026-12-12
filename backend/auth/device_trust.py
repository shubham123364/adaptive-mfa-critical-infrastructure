"""
Device trust service.

A device is identified by a random 256-bit identifier kept in an HttpOnly
cookie (adaptive_mfa_device). PostgreSQL stores only its SHA-256 hash.

Trust is established ONLY by a login that completed a factor (TOTP, push,
WebAuthn). A password-only session never makes a device trusted, so a
stolen password cannot "launder" an attacker's browser into a trusted one.

Limitation (documented): a cookie is not cryptographic device identity.
It can be copied with the browser profile. It is a familiarity signal for
the risk engine, not proof of possession; phishing-resistant proof comes
from WebAuthn.
"""

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import Request, Response
from sqlalchemy.orm import Session

from backend.auth.client_context import get_client_ip as _lab_client_ip
from backend.config import SESSION_COOKIE_SECURE
from backend.models import AuditLog, TrustedDevice, User

DEVICE_COOKIE_NAME = "adaptive_mfa_device"
DEVICE_COOKIE_MAX_AGE = 180 * 24 * 60 * 60
STALE_AFTER = timedelta(days=30)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def hash_device_id(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def device_hash_from_request(request: Request | None) -> str | None:
    if request is None:
        return None
    raw = request.cookies.get(DEVICE_COOKIE_NAME)
    if not raw or len(raw) < 20 or len(raw) > 100:
        return None
    return hash_device_id(raw)


def classify_device(db: Session, user_id: int, device_hash: str | None, now: datetime | None = None):
    """Return (status, TrustedDevice|None). Status keys match scoring.DEVICE_VALUES."""

    if not device_hash:
        return "missing", None

    device = (
        db.query(TrustedDevice)
        .filter(TrustedDevice.user_id == user_id, TrustedDevice.device_identifier_hash == device_hash)
        .order_by(TrustedDevice.id.desc())
        .first()
    )

    if device is None:
        return "unknown", None
    if device.revoked_at is not None or not device.is_trusted:
        return "revoked", device

    last_seen = _as_utc(device.last_seen_at) or _as_utc(device.created_at)
    if last_seen and (now or utc_now()) - last_seen > STALE_AFTER:
        return "trusted_stale", device
    return "trusted", device


def _set_cookie(response: Response, raw: str):
    response.set_cookie(
        key=DEVICE_COOKIE_NAME,
        value=raw,
        max_age=DEVICE_COOKIE_MAX_AGE,
        httponly=True,
        secure=SESSION_COOKIE_SECURE,
        samesite="lax",
        path="/",
    )


def ensure_device_identifier(request: Request | None, response: Response) -> str:
    """
    Return the hash of the caller's device identifier, issuing a fresh
    identifier cookie if the browser has none. Issuing an identifier does
    NOT make the device trusted; it only lets a session be bound to it.
    """
    existing = device_hash_from_request(request)
    if existing:
        return existing
    raw = secrets.token_urlsafe(32)
    _set_cookie(response, raw)
    return hash_device_id(raw)


def trust_device_after_mfa(
    db: Session,
    user: User,
    request: Request | None,
    response: Response,
    method: str,
    correlation_id: str | None = None,
) -> TrustedDevice:
    """Register (or refresh) the caller's device after a completed factor."""

    now = utc_now()
    raw = request.cookies.get(DEVICE_COOKIE_NAME) if request is not None else None
    if raw and not (20 <= len(raw) <= 100):
        raw = None

    status, device = classify_device(db, user.id, hash_device_id(raw) if raw else None, now)

    if status in ("trusted", "trusted_stale"):
        device.last_seen_at = now
        return device

    if status == "revoked" or raw is None:
        # Never resurrect a revoked identifier: issue a fresh one.
        raw = secrets.token_urlsafe(32)

    user_agent = (request.headers.get("user-agent", "") if request is not None else "")[:120] or None
    device = TrustedDevice(
        user_id=user.id,
        device_identifier_hash=hash_device_id(raw),
        device_name=_friendly_name(user_agent),
        is_trusted=True,
        created_at=now,
        last_seen_at=now,
        trusted_via=method,
        user_agent=user_agent,
    )
    db.add(device)
    db.flush()
    db.add(AuditLog(
        user_id=user.id,
        event_type="DEVICE_TRUSTED",
        description=f"Device registered as trusted after {method}",
        source_ip=_lab_client_ip(request) if request is not None else None,
        severity="INFO",
        correlation_id=correlation_id,
        details={"device_id": device.id, "trusted_via": method},
    ))
    _set_cookie(response, raw)
    return device


def touch_trusted_device(db: Session, user_id: int, device_hash: str | None):
    """Update last_seen for an already-trusted device (password-only login)."""
    status, device = classify_device(db, user_id, device_hash)
    if status in ("trusted", "trusted_stale"):
        device.last_seen_at = utc_now()


def revoke_device(db: Session, device: TrustedDevice, source_ip: str | None = None) -> bool:
    if device.revoked_at is not None:
        return False
    device.is_trusted = False
    device.revoked_at = utc_now()
    db.add(AuditLog(
        user_id=device.user_id,
        event_type="DEVICE_REVOKED",
        description="Trusted device revoked",
        source_ip=source_ip,
        severity="WARNING",
        details={"device_id": device.id},
    ))
    # Sessions bound to this device end with it.
    from backend.auth.session_service import revoke_session
    from backend.models import UserSession
    bound = db.query(UserSession).filter(
        UserSession.user_id == device.user_id,
        UserSession.is_revoked.is_(False),
        (UserSession.device_id == device.id)
        | (UserSession.device_binding == device.device_identifier_hash),
    ).all()
    for user_session in bound:
        revoke_session(db, user_session, "device_revoked", source_ip)
    return True


def device_view(device: TrustedDevice, current_hash: str | None = None) -> dict:
    return {
        "id": device.id,
        "name": device.device_name,
        "trusted": bool(device.is_trusted) and device.revoked_at is None,
        "trusted_via": device.trusted_via,
        "created_at": device.created_at.isoformat() if device.created_at else None,
        "last_seen_at": device.last_seen_at.isoformat() if device.last_seen_at else None,
        "revoked_at": device.revoked_at.isoformat() if device.revoked_at else None,
        "current": current_hash is not None and device.device_identifier_hash == current_hash,
    }


def _friendly_name(user_agent: str | None) -> str:
    ua = (user_agent or "").lower()
    browser = next((b for b in ("firefox", "edg", "chrome", "safari") if b in ua), None)
    system = next((s for s in ("linux", "windows", "mac os", "android", "iphone") if s in ua), None)
    names = {"edg": "Edge", "chrome": "Chromium/Chrome", "firefox": "Firefox", "safari": "Safari",
             "linux": "Linux", "windows": "Windows", "mac os": "macOS", "android": "Android", "iphone": "iOS"}
    if browser or system:
        return " on ".join(filter(None, [names.get(browser), names.get(system)]))
    return "Unrecognised client"
