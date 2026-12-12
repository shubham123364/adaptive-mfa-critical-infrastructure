"""
Phase 5: security controls.

Login throttling with progressive backoff, per-IP lockout, registration
limits, correlation ids, security headers, and session security (device
binding, idle timeout, network change, replacement, device revocation).
"""

import uuid
from datetime import timedelta
from unittest.mock import patch

import pytest

from backend.auth import attempt_limits, login_throttle
from backend.auth.device_trust import DEVICE_COOKIE_NAME
from backend.auth.session_service import utc_now
from backend.config import SESSION_COOKIE_NAME
from backend.models import AuditLog, LoginAttempt, TrustedDevice, UserSession
from tests.conftest import TEST_PASSWORD
from tests.test_adaptive_login import HQ, REMOTE, THREAT, enrolled, login as lab_login, passkey_complete  # noqa: F401

WRONG = "Wrong-Password-123"


def attempt(client, username, password=TEST_PASSWORD, ip=None):
    headers = {"X-Lab-Client-IP": ip} if ip else {}
    return client.post("/auth/login", json={"username": username, "password": password}, headers=headers)


@pytest.fixture
def small_limits():
    """Smaller thresholds keep the tests short; the logic is the same."""
    with patch("backend.config.LOGIN_MAX_FAILURES", 3), \
         patch("backend.config.LOGIN_LOCKOUT_BASE_SECONDS", 60), \
         patch("backend.config.LOGIN_LOCKOUT_MAX_SECONDS", 900), \
         patch("backend.config.IP_MAX_FAILURES", 5):
        yield


# --------------------------------------------------
# LOGIN THROTTLING
# --------------------------------------------------

def test_default_lockout_after_ten_failures_blocks_even_correct_password(client, db, make_user):
    """10 wrong passwords lock the username; the correct password then gets 429 and no session."""
    user = make_user()
    codes = [attempt(client, user.username, WRONG).status_code for _ in range(10)]
    assert codes == [401] * 10

    r = attempt(client, user.username)
    assert r.status_code == 429
    assert int(r.headers["Retry-After"]) > 0
    detail = r.json()["detail"]
    assert detail["scope"] == "username" and detail["retry_after_seconds"] <= 60
    assert SESSION_COOKIE_NAME not in client.cookies
    assert db.query(UserSession).filter_by(user_id=user.id).count() == 0
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="ACCOUNT_TEMPORARILY_LOCKED").count() == 1
    throttled = db.query(LoginAttempt).filter_by(correlation_id=detail["correlation_id"]).one()
    assert throttled.decision == "THROTTLED" and throttled.success is False


def test_unknown_username_locks_the_same_way(client, small_limits):
    """Lockout does not reveal whether an account exists."""
    codes = [attempt(client, "no_such_user_x", WRONG).status_code for _ in range(4)]
    assert codes == [401, 401, 401, 429]


def test_progressive_backoff_doubles_lock(client, make_user, small_limits):
    """Second lockout within 24 h lasts twice as long as the first."""
    user = make_user()
    with patch("backend.config.IP_MAX_FAILURES", 100):   # isolate the per-username rule
        for _ in range(3):
            attempt(client, user.username, WRONG)
        first = int(attempt(client, user.username).headers["Retry-After"])
        assert 50 <= first <= 60

        attempt_limits.reset(f"lock:user:{login_throttle._uid(user.username)}")   # lock expires
        for _ in range(3):
            assert attempt(client, user.username, WRONG).status_code == 401
        second = int(attempt(client, user.username).headers["Retry-After"])
        assert 110 <= second <= 120


def test_backoff_is_capped():
    with patch("backend.config.LOGIN_LOCKOUT_BASE_SECONDS", 60), \
         patch("backend.config.LOGIN_LOCKOUT_MAX_SECONDS", 900):
        assert [login_throttle.lock_seconds_for_level(n) for n in (1, 2, 3, 4, 5, 6)] == \
            [60, 120, 240, 480, 900, 900]


def test_username_case_does_not_bypass_lock(client, make_user, small_limits):
    user = make_user()
    for _ in range(3):
        attempt(client, user.username, WRONG)
    assert attempt(client, user.username.upper()).status_code == 429


def test_ip_lockout_stops_password_spraying(client, db, make_user, lab_mode, small_limits):
    """5 failures across different usernames from one IP lock that IP, not other IPs."""
    victim = make_user()
    for i in range(5):
        assert attempt(client, f"spray_target_{i}", WRONG, ip="198.51.100.77").status_code == 401
    r = attempt(client, victim.username, ip="198.51.100.77")
    assert r.status_code == 429 and r.json()["detail"]["scope"] == "ip"
    assert db.query(AuditLog).filter_by(event_type="SOURCE_IP_TEMPORARILY_LOCKED",
                                        source_ip="198.51.100.77").count() == 1
    assert attempt(client, victim.username, WRONG, ip=HQ).status_code == 401   # other IPs unaffected


def test_successful_login_clears_failure_history(client, make_user, low_risk, small_limits):
    user = make_user()
    for _ in range(2):
        attempt(client, user.username, WRONG)
    assert attempt(client, user.username).status_code == 200
    for _ in range(2):
        assert attempt(client, user.username, WRONG).status_code == 401
    assert attempt(client, user.username).status_code == 200


def test_registration_rate_limited_per_ip(client):
    with patch("backend.config.REGISTRATIONS_PER_IP_PER_HOUR", 2):
        codes = []
        for i in range(3):
            n = uuid.uuid4().hex[:8]
            codes.append(client.post("/auth/register", json={
                "username": f"reg_{n}", "email": f"reg_{n}@mfa-lab.org",
                "password": "Grid-Station-Key-4417"}).status_code)
    assert codes == [201, 201, 429]


# --------------------------------------------------
# CORRELATION IDS AND HEADERS
# --------------------------------------------------

def test_every_response_has_a_correlation_id(client):
    r = client.get("/health")
    assert uuid.UUID(r.headers["X-Correlation-ID"])


def test_valid_incoming_correlation_id_is_kept_invalid_is_replaced(client):
    mine = str(uuid.uuid4())
    assert client.get("/health", headers={"X-Correlation-ID": mine}).headers["X-Correlation-ID"] == mine
    replaced = client.get("/health", headers={"X-Correlation-ID": "<script>"}).headers["X-Correlation-ID"]
    assert replaced != "<script>" and uuid.UUID(replaced)


def test_audit_rows_carry_the_request_correlation_id(client, db, make_user, low_risk):
    user = make_user()
    failed = attempt(client, user.username, WRONG)
    cid = failed.headers["X-Correlation-ID"]
    assert db.query(AuditLog).filter_by(event_type="LOGIN_FAILED", correlation_id=cid).count() == 1

    attempt(client, user.username)
    out = client.post("/auth/logout")
    cid = out.headers["X-Correlation-ID"]
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="USER_LOGOUT").one().correlation_id == cid


def test_security_headers(client):
    api = client.get("/health")
    assert api.headers["X-Content-Type-Options"] == "nosniff"
    assert api.headers["X-Frame-Options"] == "DENY"
    assert api.headers["Referrer-Policy"] == "no-referrer"
    assert api.headers["Cache-Control"] == "no-store"
    page = client.get("/infrastructure-portal")
    assert "frame-ancestors 'none'" in page.headers["Content-Security-Policy"]
    assert "Content-Security-Policy" not in client.get("/docs").headers


def test_rate_limit_response_exposes_no_password_or_account_hint(client, make_user, small_limits):
    user = make_user()
    for _ in range(3):
        attempt(client, user.username, WRONG)
    body = attempt(client, user.username).text
    assert TEST_PASSWORD not in body and "known_user" not in body


# --------------------------------------------------
# SESSION SECURITY
# --------------------------------------------------

def test_stolen_session_cookie_rejected_on_another_device(client, new_client, db, make_user, low_risk):
    """Session reuse: the cookie alone, replayed from another browser, is refused and the session ends."""
    user = make_user()
    assert attempt(client, user.username).status_code == 200
    stolen = client.cookies[SESSION_COOKIE_NAME]

    attacker = new_client()
    attacker.cookies.set(SESSION_COOKIE_NAME, stolen)
    r = attacker.get("/auth/me")
    assert r.status_code == 401 and "device" in r.json()["detail"]

    row = db.query(UserSession).filter_by(user_id=user.id).one()
    assert row.is_revoked and row.revoked_reason == "device_mismatch"
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="SESSION_REUSE_DETECTED").count() == 1
    assert client.get("/auth/me").status_code == 401      # the hijacked session is gone for everyone


def test_session_with_its_own_device_keeps_working(client, low_risk, make_user):
    user = make_user()
    attempt(client, user.username)
    assert client.get("/auth/me").status_code == 200
    assert client.get("/auth/me").status_code == 200


def test_idle_session_is_revoked(client, db, make_user, low_risk):
    user = make_user()
    attempt(client, user.username)
    row = db.query(UserSession).filter_by(user_id=user.id).one()
    row.last_seen_at = utc_now() - timedelta(minutes=31)
    db.commit()
    r = client.get("/auth/me")
    assert r.status_code == 401 and "inactivity" in r.json()["detail"]
    db.refresh(row)
    assert row.revoked_reason == "idle_timeout"
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="SESSION_IDLE_TIMEOUT").count() == 1


def test_session_used_from_threat_ip_is_revoked(client, db, make_user, low_risk, lab_mode):
    user = make_user()
    assert attempt(client, user.username, ip=HQ).status_code == 200
    r = client.get("/auth/me", headers={"X-Lab-Client-IP": THREAT})
    assert r.status_code == 401
    row = db.query(UserSession).filter_by(user_id=user.id).one()
    assert row.revoked_reason == "threat_ip"
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="SESSION_REVOKED_THREAT_IP").count() == 1


def test_network_change_is_audited_once(client, db, make_user, low_risk, lab_mode):
    user = make_user()
    attempt(client, user.username, ip=HQ)
    for _ in range(2):
        assert client.get("/auth/me", headers={"X-Lab-Client-IP": REMOTE}).status_code == 200
    events = db.query(AuditLog).filter_by(user_id=user.id, event_type="SESSION_IP_CHANGED").all()
    assert len(events) == 1 and events[0].details["previous_ip"] == HQ
    assert db.query(UserSession).filter_by(user_id=user.id).one().last_seen_ip == REMOTE


def test_new_login_replaces_the_browsers_previous_session(client, db, make_user, low_risk):
    user = make_user()
    attempt(client, user.username)
    attempt(client, user.username)
    rows = db.query(UserSession).filter_by(user_id=user.id).order_by(UserSession.id).all()
    assert len(rows) == 2
    assert rows[0].is_revoked and rows[0].revoked_reason == "replaced"
    assert not rows[1].is_revoked


def test_revoking_a_device_ends_its_sessions(client, db, enrolled, lab_mode):
    user, key = enrolled
    assert passkey_complete(client, user, key, lab_login(client, user)).status_code == 200
    device = db.query(TrustedDevice).filter_by(user_id=user.id).one()
    assert client.post(f"/devices/{device.id}/revoke").status_code == 200
    assert client.get("/auth/me").status_code == 401
    row = db.query(UserSession).filter_by(user_id=user.id).one()
    assert row.revoked_reason == "device_revoked"
    assert DEVICE_COOKIE_NAME in client.cookies


def test_cloned_authenticator_counter_regression_rejected(client, db, make_user, mfa_required):
    """WebAuthn replay/clone defence: an assertion whose signature counter goes backwards is refused."""
    from backend.models import MFAMethod
    from tests.softkey import SoftKey
    from tests.test_webauthn import passkey_login, register
    user, key = make_user(), SoftKey()
    assert register(client, user, key).status_code == 200
    client.cookies.delete(SESSION_COOKIE_NAME)
    for _ in range(3):
        r, _, _ = passkey_login(client, user, key)
        assert r.status_code == 200
        client.cookies.delete(SESSION_COOKIE_NAME)
    assert db.query(MFAMethod).filter_by(user_id=user.id, method_type="WEBAUTHN").one().sign_count == 3

    key.count = 0        # a copy of the key taken before those logins
    r, _, _ = passkey_login(client, user, key)
    assert r.status_code == 401
    assert SESSION_COOKIE_NAME not in client.cookies
