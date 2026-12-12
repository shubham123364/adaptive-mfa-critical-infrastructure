"""
Phase 3: push MFA simulator - device binding, number matching, approval,
denial, expiry, cancellation, replay and anti-bombing controls.
"""

import hashlib
from datetime import datetime, timedelta, timezone

import pytest

from backend.config import SESSION_COOKIE_NAME
from backend.models import AuditLog, MFAMethod, PushChallenge, UserSession
from tests.conftest import TEST_PASSWORD, login_for_challenge

SIM = {"Authorization": "Bearer pytest-only-simulator-token"}


def enroll_push(client, user):
    r = client.post("/mfa/push/enroll", json={"username": user.username, "password": TEST_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["device_token"]}


def request_push(client, login_challenge):
    r = client.post("/mfa/push/request", json={"login_challenge_id": login_challenge})
    assert r.status_code == 200, r.text
    return r.json()


def wrong_number(right):
    return "000000" if right != "000000" else "111111"


@pytest.fixture
def push_user(client, make_user, mfa_required):
    user = make_user()
    device = enroll_push(client, user)
    return user, device


def test_enroll_returns_device_token_once_and_stores_digest(client, db, make_user):
    """Enrollment returns a device token; DB stores only its SHA-256 digest."""
    user = make_user()
    r = client.post("/mfa/push/enroll", json={"username": user.username, "password": TEST_PASSWORD})
    token = r.json()["device_token"]
    row = db.query(MFAMethod).filter_by(user_id=user.id, method_type="PUSH").one()
    assert row.device_token_digest == hashlib.sha256(token.encode()).hexdigest()
    assert token not in (row.secret_encrypted or "")


def test_number_shown_to_login_screen_but_never_to_device(client, push_user):
    """/request returns number_code; the device and operator lists do not."""
    user, device = push_user
    lc = login_for_challenge(client, user.username)
    push = request_push(client, lc)
    assert len(push["number_code"]) == 6

    dev = client.get("/mfa/push/device/pending", headers=device).json()
    assert dev["pending_count"] == 1 and "number_code" not in dev["challenges"][0]
    assert push["number_code"] not in client.get("/mfa/push/device/pending", headers=device).text
    op = client.get("/mfa/push/simulator/pending", headers=SIM).json()
    assert all("number_code" not in c for c in op["challenges"])


def test_approve_with_number_then_complete_issues_session(client, db, push_user):
    """Correct number -> approved -> complete -> session PASSWORD_PUSH; replay of complete -> 409."""
    user, device = push_user
    lc = login_for_challenge(client, user.username)
    push = request_push(client, lc)
    cid = push["challenge_id"]

    assert client.post("/mfa/push/complete", json={"challenge_id": cid, "login_challenge_id": lc}).status_code == 409
    r = client.post("/mfa/push/device/respond", headers=device,
                    json={"challenge_id": cid, "decision": "approve", "number_code": push["number_code"]})
    assert r.status_code == 200 and r.json()["status"] == "approved"
    assert client.get(f"/mfa/push/status/{cid}", params={"login_challenge_id": lc}).json()["status"] == "approved"

    r = client.post("/mfa/push/complete", json={"challenge_id": cid, "login_challenge_id": lc})
    assert r.status_code == 200 and SESSION_COOKIE_NAME in client.cookies
    assert db.query(UserSession).filter_by(user_id=user.id).one().authentication_method == "PASSWORD_PUSH"
    assert client.post("/mfa/push/complete", json={"challenge_id": cid, "login_challenge_id": lc}).status_code == 409


def test_approval_without_or_with_wrong_number_rejected(client, push_user):
    """Approve with no number or a wrong number -> 401; challenge stays pending."""
    user, device = push_user
    lc = login_for_challenge(client, user.username)
    push = request_push(client, lc)
    cid = push["challenge_id"]
    assert client.post("/mfa/push/device/respond", headers=device,
                       json={"challenge_id": cid, "decision": "approve"}).status_code == 401
    assert client.post("/mfa/push/device/respond", headers=device,
                       json={"challenge_id": cid, "decision": "approve",
                             "number_code": wrong_number(push["number_code"])}).status_code == 401
    assert client.get(f"/mfa/push/status/{cid}", params={"login_challenge_id": lc}).json()["status"] == "pending"


def test_three_wrong_numbers_lock_and_deny(client, db, push_user):
    """3rd wrong number -> 423, challenge denied, completion forbidden, login transaction ended."""
    user, device = push_user
    lc = login_for_challenge(client, user.username)
    push = request_push(client, lc)
    cid, bad = push["challenge_id"], wrong_number(push["number_code"])
    codes = [client.post("/mfa/push/device/respond", headers=device,
                         json={"challenge_id": cid, "decision": "approve", "number_code": bad}).status_code
             for _ in range(3)]
    assert codes == [401, 401, 423]
    assert client.post("/mfa/push/complete", json={"challenge_id": cid, "login_challenge_id": lc}).status_code == 403
    # Even the right number no longer works.
    assert client.post("/mfa/push/device/respond", headers=device,
                       json={"challenge_id": cid, "decision": "approve",
                             "number_code": push["number_code"]}).status_code == 409
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="PUSH_NUMBER_MISMATCH").count() == 3


def test_deny_ends_login(client, db, push_user):
    """Deny -> status denied, complete 403, new push on the same login 410, audit PUSH_MFA_DENIED."""
    user, device = push_user
    lc = login_for_challenge(client, user.username)
    cid = request_push(client, lc)["challenge_id"]
    r = client.post("/mfa/push/device/respond", headers=device, json={"challenge_id": cid, "decision": "deny"})
    assert r.json()["status"] == "denied"
    assert client.post("/mfa/push/complete", json={"challenge_id": cid, "login_challenge_id": lc}).status_code == 403
    assert client.post("/mfa/push/request", json={"login_challenge_id": lc}).status_code == 410
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="PUSH_MFA_DENIED").count() == 1


def test_double_approval_rejected(client, push_user):
    """Approving an already approved challenge -> 409."""
    user, device = push_user
    lc = login_for_challenge(client, user.username)
    push = request_push(client, lc)
    body = {"challenge_id": push["challenge_id"], "decision": "approve", "number_code": push["number_code"]}
    assert client.post("/mfa/push/device/respond", headers=device, json=body).status_code == 200
    assert client.post("/mfa/push/device/respond", headers=device, json=body).status_code == 409


def test_expired_challenge_cannot_be_approved(client, db, push_user):
    """Past expires_at: approve -> 410, status expired, PUSH_MFA_EXPIRED audit."""
    user, device = push_user
    lc = login_for_challenge(client, user.username)
    push = request_push(client, lc)
    row = db.query(PushChallenge).filter_by(challenge_id=push["challenge_id"]).one()
    row.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    db.commit()

    r = client.post("/mfa/push/device/respond", headers=device, json={
        "challenge_id": push["challenge_id"], "decision": "approve", "number_code": push["number_code"]})
    assert r.status_code in (404, 410)  # already swept by the pending list, or expired on respond
    db.expire_all()
    assert db.query(PushChallenge).filter_by(challenge_id=push["challenge_id"]).one().status == "expired"
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="PUSH_MFA_EXPIRED").count() >= 1


def test_cancel(client, db, push_user):
    """Cancel -> cancelled; device can no longer approve (409); audit PUSH_MFA_CANCELLED."""
    user, device = push_user
    lc = login_for_challenge(client, user.username)
    push = request_push(client, lc)
    r = client.post("/mfa/push/cancel", json={"login_challenge_id": lc})
    assert r.status_code == 200 and r.json()["cancelled"] == 1
    assert client.post("/mfa/push/device/respond", headers=device, json={
        "challenge_id": push["challenge_id"], "decision": "approve",
        "number_code": push["number_code"]}).status_code == 409
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="PUSH_MFA_CANCELLED").count() == 1


def test_pending_cap_and_throttle_event(client, db, push_user):
    """3 pending allowed; 4th -> 429 and PUSH_MFA_THROTTLED."""
    user, _ = push_user
    lc = login_for_challenge(client, user.username)
    codes = [client.post("/mfa/push/request", json={"login_challenge_id": lc}).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="PUSH_MFA_THROTTLED").count() == 1


def test_bombing_rate_limit_raises_alert_once(client, db, push_user):
    """More than 5 requests in 10 min -> 429 and exactly one PUSH_BOMBING_SUSPECTED alert."""
    user, _ = push_user
    lc = login_for_challenge(client, user.username)
    codes = []
    for _ in range(8):
        r = client.post("/mfa/push/request", json={"login_challenge_id": lc})
        codes.append(r.status_code)
        client.post("/mfa/push/cancel", json={"login_challenge_id": lc})  # keep under the pending cap
    assert codes[:5] == [200] * 5 and set(codes[5:]) == {429}
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="PUSH_BOMBING_SUSPECTED").count() == 1


def test_device_of_another_user_cannot_see_or_approve(client, make_user, push_user):
    """Bob's device token cannot list or approve Alice's request (404)."""
    alice, _ = push_user
    bob = make_user()
    bob_device = enroll_push(client, bob)
    lc = login_for_challenge(client, alice.username)
    push = request_push(client, lc)
    assert client.get("/mfa/push/device/pending", headers=bob_device).json()["pending_count"] == 0
    assert client.post("/mfa/push/device/respond", headers=bob_device, json={
        "challenge_id": push["challenge_id"], "decision": "approve",
        "number_code": push["number_code"]}).status_code == 404


def test_operator_console_requires_token(client):
    """No token 401, wrong token 403."""
    assert client.get("/mfa/push/simulator/pending").status_code == 401
    assert client.get("/mfa/push/simulator/pending", headers={"Authorization": "Bearer nope"}).status_code == 403


def test_unknown_device_token_rejected(client):
    """A random device token is rejected with 401."""
    assert client.get("/mfa/push/device/pending", headers={"Authorization": "Bearer random"}).status_code == 401
