"""
Phase 3: the Phase 1 critical finding.

Before the fix, an attacker holding only a password could enroll their own
passkey, TOTP or push device and then log in. These tests replay that attack.
"""

import pytest

from backend.config import SESSION_COOKIE_NAME
from backend.models import AuditLog, MFAMethod
from tests.conftest import TEST_PASSWORD
from tests.softkey import SoftKey
from tests.test_webauthn import passkey_login, register


@pytest.fixture
def victim(client, make_user, mfa_required):
    """An employee who already has a passkey."""
    user, key = make_user(), SoftKey()
    assert register(client, user, key).status_code == 200
    client.cookies.clear()
    return user, key


def attacker_calls(c, user):
    return {
        "webauthn": c.post("/mfa/webauthn/register/options",
                           json={"username": user.username, "password": TEST_PASSWORD}).status_code,
        "totp": c.post("/mfa/totp/enroll",
                       json={"username": user.username, "password": TEST_PASSWORD}).status_code,
        "push": c.post("/mfa/push/enroll",
                       json={"username": user.username, "password": TEST_PASSWORD}).status_code,
    }


def test_stolen_password_without_session_cannot_add_factor(new_client, db, victim):
    """Attacker with the password but no session: every enrollment endpoint returns 401."""
    user, _ = victim
    attacker = new_client()
    assert set(attacker_calls(attacker, user).values()) == {401}
    assert db.query(MFAMethod).filter_by(user_id=user.id).count() == 1
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="MFA_CHANGE_DENIED").count() == 3


def test_password_only_session_cannot_add_factor(new_client, db, victim, low_risk):
    """A LOW-risk password-only session (baseline policy) cannot add a factor: 403."""
    user, _ = victim
    attacker = new_client()
    from unittest.mock import patch
    # The original specification (no untrusted-device rule) is what gives a password-only
    # session here; the enrollment guard must hold even then.
    with patch("backend.routes.auth.BASELINE_METHOD", "PASSWORD"), \
         patch("backend.config.STEP_UP_UNTRUSTED_DEVICE", False):
        # Victim has a factor, but employees at LOW risk get password-only sessions.
        r = attacker.post("/auth/login", json={"username": user.username, "password": TEST_PASSWORD})
    assert r.status_code == 200 and SESSION_COOKIE_NAME in attacker.cookies
    assert set(attacker_calls(attacker, user).values()) == {403}
    assert db.query(MFAMethod).filter_by(user_id=user.id).count() == 1


def test_session_of_another_user_cannot_change_factors(new_client, make_user, victim):
    """Bob's MFA session cannot enroll factors on Alice's account (403)."""
    alice, _ = victim
    bob, bob_key = make_user(), SoftKey()
    c = new_client()
    assert register(c, bob, bob_key).status_code == 200
    r, _, _ = passkey_login(c, bob, bob_key)
    assert r.status_code == 200
    assert c.post("/mfa/totp/enroll", json={"username": alice.username, "password": TEST_PASSWORD}).status_code == 403


def test_owner_with_mfa_session_can_add_second_factor(new_client, db, victim):
    """After a passkey login the owner can add TOTP and a second passkey (200)."""
    user, key = victim
    c = new_client()
    r, _, _ = passkey_login(c, user, key)
    assert r.status_code == 200
    assert c.post("/mfa/totp/enroll", json={"username": user.username, "password": TEST_PASSWORD}).status_code == 200
    assert register(c, user, SoftKey()).status_code == 200
    assert db.query(MFAMethod).filter_by(user_id=user.id, method_type="WEBAUTHN").count() == 2


def test_full_attack_replay_fails(new_client, victim):
    """The exact Phase 1 attack: register attacker passkey with the password, then log in. Blocked at step 1."""
    user, _ = victim
    attacker, key = new_client(), SoftKey()
    o = attacker.post("/mfa/webauthn/register/options", json={"username": user.username, "password": TEST_PASSWORD})
    assert o.status_code == 401
    v = attacker.post("/mfa/webauthn/register/verify", json={
        "username": user.username, "password": TEST_PASSWORD,
        "credential": key.register({"challenge": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})})
    assert v.status_code == 401
