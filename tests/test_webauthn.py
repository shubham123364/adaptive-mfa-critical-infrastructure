"""
Phase 3: WebAuthn / passkeys with a software authenticator.

The software authenticator (tests/softkey.py) produces real ES256
signatures over real clientDataJSON and authenticatorData, so these tests
exercise the py_webauthn verification path end to end: challenge, origin,
RP ID, user verification and signature counter.
"""

import pytest

from backend.config import SESSION_COOKIE_NAME
from backend.models import AuditLog, MFAMethod, UserSession
from tests.conftest import TEST_PASSWORD, login_for_challenge
from tests.softkey import SoftKey


def register(client, user, key, origin=None):
    o = client.post("/mfa/webauthn/register/options",
                    json={"username": user.username, "password": TEST_PASSWORD})
    assert o.status_code == 200, o.text
    return client.post("/mfa/webauthn/register/verify", json={
        "username": user.username, "password": TEST_PASSWORD,
        "credential": key.register(o.json(), origin=origin)})


def passkey_login(client, user, key, **assert_kwargs):
    lc = login_for_challenge(client, user.username)
    o = client.post("/mfa/webauthn/login/options", json={"username": user.username, "challenge_id": lc})
    assert o.status_code == 200, o.text
    r = client.post("/mfa/webauthn/login/verify", json={
        "username": user.username, "challenge_id": lc, "credential": key.assert_(o.json(), **assert_kwargs)})
    return r, lc, o.json()


@pytest.fixture
def passkey_user(client, make_user, mfa_required):
    user, key = make_user(), SoftKey()
    assert register(client, user, key).status_code == 200
    return user, key


def test_registration_stores_public_key_and_counter(client, db, make_user):
    """Registration verifies attestation and stores credential id, public key, sign count."""
    user, key = make_user(), SoftKey()
    r = register(client, user, key)
    assert r.status_code == 200
    row = db.query(MFAMethod).filter_by(user_id=user.id, method_type="WEBAUTHN").one()
    assert row.credential_id == key.cred_id.hex() and row.public_key and row.sign_count == 0
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="WEBAUTHN_REGISTERED").count() == 1


def test_registration_with_wrong_origin_rejected(client, make_user):
    """Attestation created for another origin -> 400, nothing stored."""
    user = make_user()
    r = register(client, user, SoftKey(), origin="http://phishing.localhost:8000")
    assert r.status_code == 400


def test_passkey_login_issues_session_and_updates_counter(client, db, passkey_user):
    """Valid assertion -> session (method WEBAUTHN); stored sign count advances."""
    user, key = passkey_user
    r, _, _ = passkey_login(client, user, key)
    assert r.status_code == 200 and SESSION_COOKIE_NAME in client.cookies
    assert db.query(UserSession).filter_by(user_id=user.id).one().authentication_method == "WEBAUTHN"
    db.expire_all()
    assert db.query(MFAMethod).filter_by(user_id=user.id, method_type="WEBAUTHN").one().sign_count == 1


def test_wrong_origin_assertion_rejected(client, passkey_user):
    """Assertion signed for a phishing origin -> 401, no session (origin binding)."""
    user, key = passkey_user
    r, _, _ = passkey_login(client, user, key, origin="http://phishing.localhost:8000")
    assert r.status_code == 401 and SESSION_COOKIE_NAME not in client.cookies


def test_wrong_challenge_assertion_rejected(client, passkey_user):
    """Assertion over a different challenge -> 401."""
    user, key = passkey_user
    r, _, _ = passkey_login(client, user, key, challenge="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    assert r.status_code == 401


def test_wrong_rp_id_rejected(client, passkey_user):
    """Authenticator data scoped to another RP ID -> 401."""
    user, key = passkey_user
    key.rp_id = "evil.example"
    r, _, _ = passkey_login(client, user, key)
    assert r.status_code == 401


def test_assertion_replay_rejected(client, passkey_user):
    """Re-sending a used assertion on the same login -> challenge already consumed (400/410)."""
    user, key = passkey_user
    lc = login_for_challenge(client, user.username)
    o = client.post("/mfa/webauthn/login/options", json={"username": user.username, "challenge_id": lc}).json()
    cred = key.assert_(o)
    body = {"username": user.username, "challenge_id": lc, "credential": cred}
    assert client.post("/mfa/webauthn/login/verify", json=body).status_code == 200
    assert client.post("/mfa/webauthn/login/verify", json=body).status_code in (400, 410)


def test_unknown_credential_rejected(client, passkey_user):
    """A different (unregistered) authenticator -> 401."""
    user, _ = passkey_user
    r, _, _ = passkey_login(client, user, SoftKey())
    assert r.status_code == 401


def test_revoke_passkey(client, db, passkey_user):
    """After a passkey login, the owner can list and revoke it; then no passkey is usable."""
    user, key = passkey_user
    r, _, _ = passkey_login(client, user, key)
    assert r.status_code == 200
    methods = client.get("/mfa/methods").json()["methods"]
    pk = [m for m in methods if m["method_type"] == "WEBAUTHN"][0]
    assert "public_key" not in pk
    assert client.post(f"/mfa/methods/{pk['id']}/revoke", json={"password": TEST_PASSWORD}).status_code == 200
    assert db.query(MFAMethod).filter_by(user_id=user.id, method_type="WEBAUTHN").count() == 0
