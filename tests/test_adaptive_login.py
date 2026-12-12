"""
Phase 4: the adaptive policy connected to the real login flow.

Uses the unpatched risk engine, LAB_MODE (X-Lab-Client-IP) to simulate the
fixture networks, and the device cookie for device trust.
"""

import urllib.parse
from unittest.mock import patch

import pyotp
import pytest

from backend.auth import attempt_limits
from backend.auth.device_trust import DEVICE_COOKIE_NAME
from backend.config import SESSION_COOKIE_NAME
from backend.models import (AuditLog, AuthenticationTransaction, LoginAttempt, RiskEvaluation,
                            TrustedDevice, UserSession)
from tests.conftest import TEST_PASSWORD
from tests.softkey import SoftKey
from tests.test_webauthn import register as register_passkey

pytestmark = pytest.mark.usefixtures("lab_mode")

HQ = "192.0.2.10"           # organisation network, Carson CA
REMOTE = "192.0.2.200"      # remote office, Sacramento CA
SUSPICIOUS = "198.51.100.23"
THREAT = "203.0.113.50"


def login(client, user, ip=HQ, password=TEST_PASSWORD):
    return client.post("/auth/login", json={"username": user.username, "password": password},
                       headers={"X-Lab-Client-IP": ip})


def passkey_complete(client, user, key, login_response):
    lc = login_response.json()["challenge"]["challenge_id"]
    o = client.post("/mfa/webauthn/login/options", json={"username": user.username, "challenge_id": lc}).json()
    return client.post("/mfa/webauthn/login/verify",
                       json={"username": user.username, "challenge_id": lc, "credential": key.assert_(o)})


@pytest.fixture
def enrolled(client, make_user):
    """Employee with a passkey, registered via the first-factor bootstrap."""
    user, key = make_user(), SoftKey()
    assert register_passkey(client, user, key).status_code == 200
    client.cookies.clear()
    return user, key


def test_first_login_new_device_steps_up_then_device_is_trusted(client, db, enrolled):
    """Demo 1+2: new device -> MEDIUM step-up; after the passkey, the device is trusted and the next login is LOW, password-only."""
    user, key = enrolled
    first = login(client, user)
    body = first.json()
    assert first.status_code == 200
    assert body["risk_level"] == "MEDIUM" and body["next_step"] == "STEP_UP_MFA_REQUIRED"
    assert body["risk"]["factors"][1]["status"] == "missing"
    assert SESSION_COOKIE_NAME not in client.cookies

    assert passkey_complete(client, user, key, first).status_code == 200
    assert DEVICE_COOKIE_NAME in client.cookies
    device = db.query(TrustedDevice).filter_by(user_id=user.id).one()
    assert device.is_trusted and device.trusted_via == "WEBAUTHN"

    client.cookies.delete(SESSION_COOKIE_NAME)
    second = login(client, user)
    assert second.json()["risk_score"] == 0
    assert second.json()["next_step"] == "AUTHENTICATED"
    assert second.json()["policy"]["required"] == "PASSWORD"


def age_history(db, user, days=2):
    """Move this user's earlier logins into the past (avoids impossible-travel in a fast test)."""
    from datetime import datetime, timedelta, timezone
    db.query(LoginAttempt).filter_by(user_id=user.id).update(
        {LoginAttempt.created_at: datetime.now(timezone.utc) - timedelta(days=days)})
    db.commit()


def test_unknown_device_after_trust_steps_up_outside_hq(client, new_client, db, enrolled):
    """Demo 2: another browser (no device cookie) scores 20 (LOW) on the HQ network, but must
    still use the passkey because the device is untrusted; from the remote office it reaches
    30 (MEDIUM) and must step up."""
    user, key = enrolled
    assert passkey_complete(client, user, key, login(client, user)).status_code == 200
    client.cookies.delete(SESSION_COOKIE_NAME)
    age_history(db, user)
    trusted = login(client, user, ip=REMOTE).json()
    assert trusted["risk_score"] == 10            # unlisted IP only
    client.cookies.delete(SESSION_COOKIE_NAME)
    age_history(db, user)

    other = new_client()
    at_hq = login(other, user, ip=HQ).json()
    # Score 20 is LOW, but the device is untrusted and the account has a passkey (Phase 7 rule).
    assert at_hq["risk_score"] == 20 and at_hq["risk_level"] == "LOW"
    assert "untrusted_device_requires_mfa" in at_hq["policy"]["rules_applied"]
    assert at_hq["next_step"] != "AUTHENTICATED" and SESSION_COOKIE_NAME not in other.cookies
    with patch("backend.config.STEP_UP_UNTRUSTED_DEVICE", False):   # the original specification
        original = login(new_client(), user, ip=HQ).json()
    assert original["risk_score"] <= 29 and original["next_step"] == "AUTHENTICATED"
    db.query(LoginAttempt).filter_by(user_id=user.id, source_ip=REMOTE).delete()
    age_history(db, user)

    attempt_limits.reset(f"login_req:user:{user.id}")   # 4 logins in this test would add a burst score
    other2 = new_client()
    r = login(other2, user, ip=REMOTE).json()
    factors = {f["factor"]: f["points"] for f in r["risk"]["factors"]}
    assert factors == {"role": 0, "device": 20, "ip_reputation": 10, "location": 0, "frequency": 0}
    assert r["risk_score"] == 30 and r["next_step"] == "STEP_UP_MFA_REQUIRED"
    assert SESSION_COOKIE_NAME not in other2.cookies


def test_password_only_session_never_trusts_a_device(client, db, make_user, low_risk):
    """A password-only login does not create a trusted device.

    Since Phase 5 the browser receives an (untrusted) device identifier so the
    session can be bound to it; that identifier still classifies as unknown.
    """
    from backend.auth.device_trust import classify_device, hash_device_id
    user = make_user()
    assert login(client, user).json()["next_step"] == "AUTHENTICATED"
    assert db.query(TrustedDevice).filter_by(user_id=user.id).count() == 0
    device_hash = hash_device_id(client.cookies[DEVICE_COOKIE_NAME])
    assert classify_device(db, user.id, device_hash)[0] == "unknown"
    row = db.query(UserSession).filter_by(user_id=user.id).one()
    assert row.device_id is None and row.device_binding == device_hash


def test_suspicious_ip_contribution_and_step_up(client, enrolled):
    """Demo 3: trusted device + suspicious fixture IP -> +20 IP, + location -> MEDIUM step-up."""
    user, key = enrolled
    assert passkey_complete(client, user, key, login(client, user)).status_code == 200
    client.cookies.delete(SESSION_COOKIE_NAME)
    r = login(client, user, ip=SUSPICIOUS).json()
    factors = {f["factor"]: f for f in r["risk"]["factors"]}
    assert factors["ip_reputation"]["status"] == "suspicious" and factors["ip_reputation"]["points"] == 20
    # Carson CA -> Frankfurt seconds after the last login is also impossible travel.
    assert factors["location"]["status"] == "impossible_travel"
    assert r["risk_score"] == 40
    assert r["risk_level"] == "MEDIUM" and r["next_step"] == "STEP_UP_MFA_REQUIRED"


def test_threat_ip_denied_no_session_no_challenge(client, db, enrolled):
    """Threat fixture IP -> 403 DENY, no session, no Redis challenge, evaluation recorded."""
    user, _ = enrolled
    r = login(client, user, ip=THREAT)
    assert r.status_code == 403 and r.json()["detail"]["decision"] == "DENY"
    assert SESSION_COOKIE_NAME not in client.cookies
    assert db.query(UserSession).filter_by(user_id=user.id).count() == 0
    assert db.query(AuthenticationTransaction).filter_by(user_id=user.id).count() == 0
    ev = db.query(RiskEvaluation).filter_by(user_id=user.id).one()
    assert ev.policy_action == "DENY" and ev.source_ip == THREAT


def test_high_score_from_brute_force_denies(client, db, enrolled):
    """Demo 4: 5 failed passwords then the correct one from an unknown device and IP -> score >= 70 -> DENY."""
    user, _ = enrolled
    for _ in range(5):
        assert login(client, user, ip=SUSPICIOUS, password="Wrong-Password-123").status_code == 401
    r = login(client, user, ip=SUSPICIOUS)
    detail = r.json()["detail"]
    assert r.status_code == 403
    assert detail["risk_score"] >= 70 and detail["risk_level"] == "HIGH"
    factors = {f["factor"]: f["points"] for f in detail["risk"]["factors"]}
    assert factors["frequency"] == 20
    assert db.query(UserSession).filter_by(user_id=user.id).count() == 0


def test_successful_mfa_resets_failure_counter(client, enrolled):
    """After a successful factor login, earlier failures stop counting."""
    user, key = enrolled
    for _ in range(3):
        login(client, user, password="Wrong-Password-123")
    assert attempt_limits.count(f"login_fail:user:{user.id}") == 3
    assert passkey_complete(client, user, key, login(client, user)).status_code == 200
    assert attempt_limits.count(f"login_fail:user:{user.id}") == 0


def test_privileged_account_low_risk_still_needs_factor(client, make_user):
    """Admin on a trusted device, known IP: score is only the role (15) but a factor is mandatory."""
    admin, key = make_user(role="admin"), SoftKey()
    assert register_passkey(client, admin, key).status_code == 200
    client.cookies.clear()
    assert passkey_complete(client, admin, key, login(client, admin)).status_code == 200
    client.cookies.delete(SESSION_COOKIE_NAME)

    r = login(client, admin).json()
    assert r["risk_score"] == 15 and r["risk_level"] == "LOW"
    assert r["next_step"] == "MFA_REQUIRED" and "privileged_requires_mfa" in r["policy"]["rules_applied"]
    assert SESSION_COOKIE_NAME not in client.cookies


def test_privileged_step_up_excludes_totp(client, db, make_user):
    """Admin with TOTP + passkey at MEDIUM risk is offered only the passkey (no downgrade)."""
    admin, key = make_user(role="admin"), SoftKey()
    assert register_passkey(client, admin, key).status_code == 200
    client.cookies.clear()
    first = login(client, admin)  # new device -> MEDIUM
    assert passkey_complete(client, admin, key, first).status_code == 200
    # add TOTP with the MFA session
    assert client.post("/mfa/totp/enroll", json={"username": admin.username, "password": TEST_PASSWORD}).status_code == 200
    client.cookies.clear()
    r = login(client, admin, ip=REMOTE).json()
    assert r["risk_level"] == "MEDIUM"
    assert r["challenge"]["allowed_methods"] == ["WEBAUTHN"]


def test_required_factor_cannot_be_bypassed_with_another_method(client, db, make_user):
    """Challenge allows WEBAUTHN only; a valid TOTP code for the same login is refused (403)."""
    user, key = make_user(role="admin"), SoftKey()
    assert register_passkey(client, user, key).status_code == 200
    client.cookies.clear()
    assert passkey_complete(client, user, key, login(client, user)).status_code == 200
    r = client.post("/mfa/totp/enroll", json={"username": user.username, "password": TEST_PASSWORD})
    secret = urllib.parse.parse_qs(urllib.parse.urlparse(r.json()["provisioning_uri"]).query)["secret"][0]
    assert client.post("/mfa/totp/confirm", json={"username": user.username, "password": TEST_PASSWORD,
                                                  "code": pyotp.TOTP(secret).now()}).status_code == 200
    client.cookies.clear()
    lc = login(client, user, ip=REMOTE).json()["challenge"]["challenge_id"]
    with patch("backend.routes.mfa.get_current_totp_step", return_value=10**8):
        v = client.post("/mfa/totp/verify", json={"challenge_id": lc, "code": pyotp.TOTP(secret).at(10**8 * 30)})
    assert v.status_code == 403
    assert SESSION_COOKIE_NAME not in client.cookies


def test_revoked_device_forces_step_up(client, db, enrolled):
    """After the owner revokes the device, the next login from it scores 'revoked' and must step up."""
    user, key = enrolled
    assert passkey_complete(client, user, key, login(client, user)).status_code == 200
    device_id = client.get("/devices").json()["devices"][0]["id"]
    assert client.post(f"/devices/{device_id}/revoke").status_code == 200
    client.cookies.delete(SESSION_COOKIE_NAME)
    r = login(client, user).json()
    assert r["next_step"] == "STEP_UP_MFA_REQUIRED"
    assert "revoked_device_step_up" in r["policy"]["rules_applied"]


def test_evaluation_transaction_and_audit_are_linked(client, db, enrolled):
    """One correlation id ties the risk evaluation, transaction, login attempts, session audit."""
    user, key = enrolled
    first = login(client, user)
    cid = first.json()["correlation_id"]
    assert passkey_complete(client, user, key, first).status_code == 200

    ev = db.query(RiskEvaluation).filter_by(correlation_id=cid).one()
    assert len(ev.factors) == 5 and ev.policy_action == "STEP_UP"
    txn = db.query(AuthenticationTransaction).filter_by(correlation_id=cid).one()
    assert txn.status == "completed" and txn.completed_method == "WEBAUTHN" and txn.session_id
    assert db.query(LoginAttempt).filter_by(correlation_id=cid, success=True).count() == 1
    events = {a.event_type for a in db.query(AuditLog).filter_by(correlation_id=cid)}
    assert {"RISK_STEP_UP_REQUIRED", "AUTHENTICATION_COMPLETED", "DEVICE_TRUSTED"} <= events
    audit = db.query(AuditLog).filter_by(correlation_id=cid, event_type="RISK_STEP_UP_REQUIRED").one()
    assert set(audit.details["contributions"]) == {"role", "device", "ip_reputation", "location", "frequency"}


def test_lab_header_ignored_when_lab_mode_off(client, make_user):
    """Without LAB_MODE the X-Lab-Client-IP header has no effect."""
    user = make_user()
    with patch("backend.config.LAB_MODE", False):
        r = login(client, user, ip=THREAT)
    assert r.status_code != 403 or r.json()["detail"] != "Login blocked by adaptive risk engine"
    body = r.json()
    detail = body.get("detail", body)
    assert not (isinstance(detail, dict) and detail.get("decision") == "DENY")
