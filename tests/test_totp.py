"""
Phase 3: TOTP enrollment, login verification, replay prevention,
brute-force limits and disable.

TOTP time is frozen by patching get_current_totp_step, so codes for
adjacent 30-second steps can be produced deterministically.
"""

import urllib.parse
from unittest.mock import patch

import pyotp
import pytest

from backend.config import SESSION_COOKIE_NAME
from backend.models import AuditLog, MFAMethod, UserSession
from tests.conftest import TEST_PASSWORD, login_for_challenge

STEP = 60_000_000  # fixed TOTP time-step used by these tests


def code_at(secret, step_offset=0):
    return pyotp.TOTP(secret).at((STEP + step_offset) * 30)


@pytest.fixture(autouse=True)
def frozen_totp_time():
    with patch("backend.routes.mfa.get_current_totp_step", return_value=STEP):
        yield


def enroll(client, user):
    r = client.post("/mfa/totp/enroll", json={"username": user.username, "password": TEST_PASSWORD})
    assert r.status_code == 200, r.text
    uri = r.json()["provisioning_uri"]
    return urllib.parse.parse_qs(urllib.parse.urlparse(uri).query)["secret"][0]


def enroll_and_confirm(client, user):
    secret = enroll(client, user)
    r = client.post("/mfa/totp/confirm", json={
        "username": user.username, "password": TEST_PASSWORD, "code": code_at(secret, -1)})
    assert r.status_code == 200, r.text
    return secret


def test_enrollment_returns_qr_and_stores_encrypted_secret(client, db, make_user):
    """Enroll: QR (base64 PNG) + otpauth URI; DB holds a Fernet token, not the secret."""
    user = make_user()
    r = client.post("/mfa/totp/enroll", json={"username": user.username, "password": TEST_PASSWORD})
    body = r.json()
    assert r.status_code == 200
    assert body["qr_code_base64"] and body["provisioning_uri"].startswith("otpauth://totp/")
    secret = urllib.parse.parse_qs(urllib.parse.urlparse(body["provisioning_uri"]).query)["secret"][0]

    row = db.query(MFAMethod).filter_by(user_id=user.id, method_type="TOTP").one()
    assert row.is_enabled is False
    assert secret not in row.secret_encrypted and row.secret_encrypted.startswith("gAAAA")
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="MFA_BOOTSTRAP_ENROLLMENT").count() == 1


def test_confirm_rejects_wrong_code_then_enables(client, db, make_user):
    """Wrong confirmation code 401; correct code enables TOTP."""
    user = make_user()
    secret = enroll(client, user)
    bad = client.post("/mfa/totp/confirm", json={"username": user.username, "password": TEST_PASSWORD, "code": "000000"
                                                 if code_at(secret, -1) != "000000" else "111111"})
    assert bad.status_code == 401
    enroll_and_confirm_ok = client.post("/mfa/totp/confirm", json={
        "username": user.username, "password": TEST_PASSWORD, "code": code_at(secret, 0)})
    assert enroll_and_confirm_ok.status_code == 200
    db.expire_all()
    assert db.query(MFAMethod).filter_by(user_id=user.id, method_type="TOTP").one().is_enabled


def test_confirm_attempts_are_limited(client, make_user):
    """After 5 wrong confirmation codes, even the right code gets 429."""
    user = make_user()
    secret = enroll(client, user)
    wrong = [c for c in ("000001", "000002", "000003", "000004", "000005", "000006") if c != code_at(secret, 0)][:5]
    for c in wrong:
        assert client.post("/mfa/totp/confirm", json={
            "username": user.username, "password": TEST_PASSWORD, "code": c}).status_code == 401
    r = client.post("/mfa/totp/confirm", json={
        "username": user.username, "password": TEST_PASSWORD, "code": code_at(secret, 0)})
    assert r.status_code == 429


def test_valid_totp_login_issues_session(client, db, make_user, mfa_required):
    """Password + valid TOTP: 200, session cookie, session method PASSWORD_TOTP."""
    user = make_user()
    secret = enroll_and_confirm(client, user)
    challenge = login_for_challenge(client, user.username)
    assert SESSION_COOKIE_NAME not in client.cookies

    r = client.post("/mfa/totp/verify", json={"challenge_id": challenge, "code": code_at(secret, 0)})
    assert r.status_code == 200
    assert r.json()["next_step"] == "AUTHENTICATED"
    assert SESSION_COOKIE_NAME in client.cookies
    assert db.query(UserSession).filter_by(user_id=user.id).one().authentication_method == "PASSWORD_TOTP"


def test_invalid_totp_gives_no_session(client, db, make_user, mfa_required):
    """Wrong code: 401, no cookie, no session row, TOTP_VERIFICATION_FAILED audit."""
    user = make_user()
    secret = enroll_and_confirm(client, user)
    challenge = login_for_challenge(client, user.username)
    wrong = "123456" if code_at(secret, 0) != "123456" else "654321"
    r = client.post("/mfa/totp/verify", json={"challenge_id": challenge, "code": wrong})
    assert r.status_code == 401
    assert SESSION_COOKIE_NAME not in client.cookies
    assert db.query(UserSession).filter_by(user_id=user.id).count() == 0
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="TOTP_VERIFICATION_FAILED").count() == 1


def test_totp_replay_rejected(new_client, make_user, mfa_required):
    """A code that already completed a login is rejected on the next login."""
    user = make_user()
    a = new_client()
    secret = enroll_and_confirm(a, user)
    code = code_at(secret, 0)
    first = login_for_challenge(a, user.username)
    assert a.post("/mfa/totp/verify", json={"challenge_id": first, "code": code}).status_code == 200

    b = new_client()
    second = login_for_challenge(b, user.username)
    assert b.post("/mfa/totp/verify", json={"challenge_id": second, "code": code}).status_code == 401


def test_confirmation_code_cannot_be_reused_for_login(client, make_user, mfa_required):
    """The code used to confirm enrollment cannot log in (same time-step)."""
    user = make_user()
    secret = enroll_and_confirm(client, user)  # confirmed with step -1
    challenge = login_for_challenge(client, user.username)
    r = client.post("/mfa/totp/verify", json={"challenge_id": challenge, "code": code_at(secret, -1)})
    assert r.status_code == 401


def test_time_window_is_plus_minus_one_step(client, make_user, mfa_required):
    """Codes from +1 step are accepted; codes 2 steps away are rejected."""
    user = make_user()
    secret = enroll_and_confirm(client, user)
    challenge = login_for_challenge(client, user.username)
    assert client.post("/mfa/totp/verify", json={"challenge_id": challenge, "code": code_at(secret, 2)}).status_code == 401
    assert client.post("/mfa/totp/verify", json={"challenge_id": challenge, "code": code_at(secret, 1)}).status_code == 200


def test_consumed_challenge_cannot_be_reused(client, make_user, mfa_required):
    """After a successful verify, the same login challenge returns 410."""
    user = make_user()
    secret = enroll_and_confirm(client, user)
    challenge = login_for_challenge(client, user.username)
    assert client.post("/mfa/totp/verify", json={"challenge_id": challenge, "code": code_at(secret, 0)}).status_code == 200
    assert client.post("/mfa/totp/verify", json={"challenge_id": challenge, "code": code_at(secret, 1)}).status_code == 410


def test_brute_force_burns_challenge_after_five_failures(client, db, make_user, mfa_required):
    """4 wrong codes -> 401; 5th -> 429 and the challenge is gone (correct code then gets 410)."""
    user = make_user()
    secret = enroll_and_confirm(client, user)
    challenge = login_for_challenge(client, user.username)
    valid = {code_at(secret, k) for k in (-1, 0, 1)}
    guesses = [f"{i:06d}" for i in range(20) if f"{i:06d}" not in valid][:5]

    statuses = [client.post("/mfa/totp/verify", json={"challenge_id": challenge, "code": g}).status_code
                for g in guesses]
    assert statuses == [401, 401, 401, 401, 429]
    assert client.post("/mfa/totp/verify", json={"challenge_id": challenge, "code": code_at(secret, 0)}).status_code == 410
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="TOTP_CHALLENGE_LOCKED").count() == 1


def test_per_user_limit_across_new_challenges(client, make_user, mfa_required):
    """Re-logging in does not reset guessing: 10 failures per user per window, then 429."""
    user = make_user()
    secret = enroll_and_confirm(client, user)
    valid = {code_at(secret, k) for k in (-1, 0, 1)}
    guesses = iter(f"{i:06d}" for i in range(100) if f"{i:06d}" not in valid)
    for _ in range(2):
        challenge = login_for_challenge(client, user.username)
        for _ in range(5):
            client.post("/mfa/totp/verify", json={"challenge_id": challenge, "code": next(guesses)})
    challenge = login_for_challenge(client, user.username)
    r = client.post("/mfa/totp/verify", json={"challenge_id": challenge, "code": code_at(secret, 0)})
    assert r.status_code == 429


def test_disable_requires_mfa_session_then_works(new_client, db, make_user, mfa_required):
    """Password alone cannot disable TOTP (401); after a TOTP login it can (200)."""
    user = make_user()
    a = new_client()
    secret = enroll_and_confirm(a, user)

    attacker = new_client()
    r = attacker.post("/mfa/totp/disable", json={"username": user.username, "password": TEST_PASSWORD})
    assert r.status_code == 401

    challenge = login_for_challenge(a, user.username)
    assert a.post("/mfa/totp/verify", json={"challenge_id": challenge, "code": code_at(secret, 0)}).status_code == 200
    assert a.post("/mfa/totp/disable", json={"username": user.username, "password": TEST_PASSWORD}).status_code == 200
    assert db.query(MFAMethod).filter_by(user_id=user.id, method_type="TOTP").count() == 0
