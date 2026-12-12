"""
Phase 2: session creation, inspection, expiry, revocation and logout.
"""

import hashlib
from datetime import datetime, timedelta, timezone

from backend.config import SESSION_COOKIE_NAME
from backend.models import AuditLog, UserSession
import pytest

from tests.conftest import TEST_PASSWORD

# These tests are about sessions, not risk: pin every login to LOW.
pytestmark = pytest.mark.usefixtures("low_risk")


def login(client, username):
    r = client.post("/auth/login", json={"username": username, "password": TEST_PASSWORD})
    assert r.status_code == 200, r.text
    return r


def test_me_requires_session(client):
    """No cookie: /auth/me returns 401."""
    assert client.get("/auth/me").status_code == 401


def test_session_token_is_random_and_stored_only_as_digest(client, db, make_user):
    """Cookie is >= 43 url-safe chars; DB stores its SHA-256 digest, never the token."""
    user = make_user()
    login(client, user.username)
    token = client.cookies[SESSION_COOKIE_NAME]
    assert len(token) >= 43

    row = db.query(UserSession).filter_by(user_id=user.id).one()
    assert row.token_digest == hashlib.sha256(token.encode()).hexdigest()
    assert row.token_digest != token


def test_session_cookie_attributes(client, make_user):
    """Session cookie is HttpOnly, SameSite=Lax, Path=/."""
    user = make_user()
    r = login(client, user.username)
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie and "path=/" in cookie


def test_me_and_session_list_never_expose_tokens(client, make_user):
    """/auth/me and /auth/sessions return session metadata only."""
    user = make_user()
    login(client, user.username)
    token = client.cookies[SESSION_COOKIE_NAME]

    me = client.get("/auth/me")
    assert me.status_code == 200
    assert me.json()["user"]["username"] == user.username
    assert me.json()["session"]["current"] is True

    listing = client.get("/auth/sessions")
    assert listing.status_code == 200
    assert len(listing.json()["sessions"]) == 1
    assert token not in me.text + listing.text
    assert "token" not in listing.text


def test_logout_revokes_and_old_cookie_cannot_be_reused(client, new_client, db, make_user):
    """After logout the server rejects the old cookie even if an attacker replays it."""
    user = make_user()
    login(client, user.username)
    stolen = client.cookies[SESSION_COOKIE_NAME]

    assert client.post("/auth/logout").status_code == 200
    assert client.get("/auth/me").status_code == 401

    attacker = new_client()
    attacker.cookies.set(SESSION_COOKIE_NAME, stolen)
    assert attacker.get("/auth/me").status_code == 401

    row = db.query(UserSession).filter_by(user_id=user.id).one()
    assert row.is_revoked and row.revoked_reason == "logout" and row.revoked_at is not None
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="USER_LOGOUT").count() == 1
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="SESSION_REVOKED").count() == 1


def test_logout_is_idempotent(client):
    """Logout without a session still returns 200."""
    assert client.post("/auth/logout").status_code == 200


def test_expired_session_rejected_and_marked(client, db, make_user):
    """A session past expires_at returns 401 'Session expired' and is marked revoked."""
    user = make_user()
    login(client, user.username)
    row = db.query(UserSession).filter_by(user_id=user.id).one()
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.commit()

    r = client.get("/auth/me")
    assert r.status_code == 401
    assert r.json()["detail"] == "Session expired"

    db.refresh(row)
    assert row.is_revoked and row.revoked_reason == "expired"


def test_revoke_specific_session(new_client, db, make_user):
    """Device A revokes device B's session: B gets 401, A keeps working."""
    user = make_user()
    a, b = new_client(), new_client()
    login(a, user.username)
    login(b, user.username)
    b_id = b.get("/auth/me").json()["session"]["id"]

    assert a.post(f"/auth/sessions/{b_id}/revoke").status_code == 200
    assert b.get("/auth/me").status_code == 401
    assert a.get("/auth/me").status_code == 200
    assert a.post(f"/auth/sessions/{b_id}/revoke").status_code == 409


def test_revoke_others(new_client, make_user):
    """revoke-others ends every session except the caller's."""
    user = make_user()
    a, b, c = new_client(), new_client(), new_client()
    for x in (a, b, c):
        login(x, user.username)
    r = a.post("/auth/sessions/revoke-others")
    assert r.status_code == 200 and "2" in r.json()["message"]
    assert b.get("/auth/me").status_code == 401
    assert c.get("/auth/me").status_code == 401
    assert a.get("/auth/me").status_code == 200


def test_cannot_revoke_another_users_session(new_client, make_user):
    """Revoking a session owned by someone else returns 404 and leaves it active."""
    alice, bob = make_user(), make_user()
    a, b = new_client(), new_client()
    login(a, alice.username)
    login(b, bob.username)
    bob_session = b.get("/auth/me").json()["session"]["id"]

    assert a.post(f"/auth/sessions/{bob_session}/revoke").status_code == 404
    assert b.get("/auth/me").status_code == 200


def test_each_login_creates_a_fresh_session(new_client, make_user):
    """Two logins produce two different tokens (no session fixation or reuse)."""
    user = make_user()
    a = new_client()
    login(a, user.username)
    first = a.cookies[SESSION_COOKIE_NAME]
    a.cookies.clear()
    login(a, user.username)
    assert a.cookies[SESSION_COOKIE_NAME] != first


def test_legacy_webauthn_session_routes_still_work(client, make_user):
    """Old frontend paths /mfa/webauthn/session and /mfa/webauthn/logout keep working."""
    user = make_user()
    login(client, user.username)
    assert client.get("/mfa/webauthn/session").status_code == 200
    assert client.post("/mfa/webauthn/logout").status_code == 200
    assert client.get("/mfa/webauthn/session").status_code == 401
    assert client.get("/auth/me").status_code == 401
