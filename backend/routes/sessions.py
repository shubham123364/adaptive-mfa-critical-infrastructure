"""
Session management endpoints.

  GET  /auth/me                      current user and session
  POST /auth/logout                  revoke the current session
  GET  /auth/sessions                list the caller's sessions
  POST /auth/sessions/{id}/revoke    revoke one of the caller's sessions
  POST /auth/sessions/revoke-others  revoke every session except this one

Session tokens and token digests are never returned.
"""

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from backend.auth.client_context import get_client_ip as _lab_client_ip
from backend.database import get_db
from backend.models import UserSession
from backend.schemas import (
    CurrentUserResponse,
    SessionListResponse,
    StatusResponse,
)
from backend.auth.session_service import (
    clear_session_cookie,
    get_current_session,
    logout_current_session,
    revoke_session,
    session_to_dict,
)

router = APIRouter(prefix="/auth", tags=["Sessions"])


def _client_ip(request: Request) -> str | None:
    return _lab_client_ip(request)


@router.get("/me", response_model=CurrentUserResponse)
def current_user(current: UserSession = Depends(get_current_session)):
    user = current.user
    return {
        "status": "authenticated",
        "user": {"id": user.id, "username": user.username, "role": user.role},
        "session": session_to_dict(current, current.id),
    }


@router.post("/logout", response_model=StatusResponse)
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    logout_current_session(request, response, db, source_ip=_client_ip(request))
    return {"status": "success", "message": "Logged out successfully"}


@router.get("/sessions", response_model=SessionListResponse)
def list_sessions(
    current: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(UserSession)
        .filter(UserSession.user_id == current.user_id)
        .order_by(UserSession.created_at.desc())
        .limit(50)
        .all()
    )
    return {"sessions": [session_to_dict(row, current.id) for row in rows]}


@router.post("/sessions/{session_id}/revoke", response_model=StatusResponse)
def revoke_one(
    session_id: int,
    request: Request,
    response: Response,
    current: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    target = db.query(UserSession).filter(
        UserSession.id == session_id,
        UserSession.user_id == current.user_id,
    ).first()

    # Same 404 for "not yours" and "does not exist".
    if target is None:
        raise HTTPException(status_code=404, detail="Session not found")

    if not revoke_session(db, target, "user_revoked", _client_ip(request)):
        raise HTTPException(status_code=409, detail="Session already revoked")

    db.commit()

    if target.id == current.id:
        clear_session_cookie(response)

    return {"status": "success", "message": "Session revoked"}


@router.post("/sessions/revoke-others", response_model=StatusResponse)
def revoke_others(
    request: Request,
    current: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    others = db.query(UserSession).filter(
        UserSession.user_id == current.user_id,
        UserSession.id != current.id,
        UserSession.is_revoked.is_(False),
    ).all()

    count = sum(
        1 for row in others
        if revoke_session(db, row, "revoke_others", _client_ip(request))
    )
    db.commit()

    return {"status": "success", "message": f"Revoked {count} other session(s)"}
