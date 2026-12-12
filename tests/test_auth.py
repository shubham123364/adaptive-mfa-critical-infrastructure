"""
Phase 2: registration, password authentication and the adaptive
password-only baseline.

Expected results are stated in each test's docstring.
"""

from unittest.mock import patch

import pytest

from backend.config import SESSION_COOKIE_NAME
from backend.models import AuditLog, LoginAttempt, MFAMethod, User, UserSession
from backend.risk_engine.scoring import RiskResult
from tests.conftest import TEST_PASSWORD


def register(client, username, password=TEST_PASSWORD, email=None):
    return client.post("/auth/register", json={
        "username": username,
        "email": email or f"{username}@mfa-lab.org",
        "password": password,
    })


def login(client, username, password=TEST_PASSWORD):
    return client.post("/auth/login", json={"username": username, "password": password})


def fixed_risk(score, decision, reasons=None):
    return patch(
        "backend.routes.auth.evaluate_login_risk",
        return_value=RiskResult(score=score, decision=decision, reasons=reasons or ["test fixture"]),
    )


# ---------------------------------------------------------------- registration

def test_registration_creates_argon2id_user_and_audit(client, db):
    """201; password stored as an Argon2id hash; USER_REGISTERED audit row with severity."""
    r = register(client, "reg_alice")
    assert r.status_code == 201
    assert r.json()["user"]["role"] == "employee"

    user = db.query(User).filter_by(username="reg_alice").one()
    assert user.password_hash.startswith("$argon2id$")
    assert TEST_PASSWORD not in user.password_hash

    audit = db.query(AuditLog).filter_by(user_id=user.id, event_type="USER_REGISTERED").one()
    assert audit.severity == "INFO"


def test_duplicate_registration_rejected(client):
    """Second registration with the same username returns 409."""
    assert register(client, "reg_dup").status_code == 201
    assert register(client, "reg_dup", email="other@mfa-lab.org").status_code == 409


@pytest.mark.parametrize("password,reason", [
    ("Short-1!", "too short"),
    ("password1234", "common password"),
    ("aaaaaaaaaaaaaaaa", "fewer than 5 distinct characters"),
    ("reg_weakuser-Pass-99", "contains the username"),
])
def test_password_policy_rejects_weak_passwords(client, password, reason):
    """422 for each weak password, and the password is never echoed in the error body."""
    r = register(client, "reg_weakuser", password=password)
    assert r.status_code == 422, reason
    assert password not in r.text


# ---------------------------------------------------------------- password login

def test_wrong_password_and_unknown_user_give_identical_error(client, make_user):
    """Both return 401 with the same generic message (no username enumeration)."""
    user = make_user()
    wrong = login(client, user.username, "Not-The-Password-123")
    unknown = login(client, "no_such_user_xyz", "Not-The-Password-123")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() == {"detail": "Invalid username or password"}
    assert SESSION_COOKIE_NAME not in wrong.cookies


def test_failed_login_is_recorded(client, db, make_user):
    """A wrong password writes a failed LoginAttempt and a LOGIN_FAILED audit row."""
    user = make_user()
    login(client, user.username, "Not-The-Password-123")
    attempt = db.query(LoginAttempt).filter_by(user_id=user.id).one()
    assert attempt.success is False and attempt.decision == "DENY"
    audit = db.query(AuditLog).filter_by(user_id=user.id, event_type="LOGIN_FAILED").one()
    assert audit.severity == "WARNING"


def test_inactive_account_cannot_log_in(client, make_user):
    """Correct password on a deactivated account returns the generic 401."""
    user = make_user(is_active=False)
    assert login(client, user.username).status_code == 401


# ---------------------------------------------------------------- adaptive baseline

def test_low_risk_employee_gets_password_only_session(client, db, make_user):
    """LOW risk + employee + BASELINE_METHOD=PASSWORD: session issued, one success attempt row."""
    user = make_user()
    with fixed_risk(0, "ALLOW"):
        r = login(client, user.username)
    body = r.json()
    assert r.status_code == 200
    assert body["next_step"] == "AUTHENTICATED"
    assert body["policy"]["required"] == "PASSWORD"
    assert SESSION_COOKIE_NAME in client.cookies

    session = db.query(UserSession).filter_by(user_id=user.id).one()
    assert session.authentication_method == "PASSWORD"
    assert db.query(LoginAttempt).filter_by(user_id=user.id, success=True).count() == 1
    assert client.get("/auth/me").status_code == 200


def test_real_engine_new_user_new_device_needs_a_factor(client, make_user):
    """Unpatched engine: a brand-new account on an unregistered device scores MEDIUM and gets no session."""
    user = make_user()
    r = login(client, user.username)
    assert r.status_code == 403
    assert SESSION_COOKIE_NAME not in client.cookies


def test_fixed_mfa_policy_blocks_password_only(client, make_user):
    """BASELINE_METHOD=MFA: the same LOW-risk login without a factor gets 403 and no session."""
    user = make_user()
    with fixed_risk(0, "ALLOW"), patch("backend.routes.auth.BASELINE_METHOD", "MFA"):
        r = login(client, user.username)
    assert r.status_code == 403
    assert SESSION_COOKIE_NAME not in client.cookies


def test_privileged_account_never_password_only(client, db, make_user):
    """Admin with a LOW score still needs MFA: 403 without a factor, no session row."""
    admin = make_user(role="admin")
    with fixed_risk(0, "ALLOW"):
        r = login(client, admin.username)
    assert r.status_code == 403
    assert SESSION_COOKIE_NAME not in client.cookies
    assert db.query(UserSession).filter_by(user_id=admin.id).count() == 0


def test_medium_risk_requires_factor_and_issues_no_session(client, db, make_user):
    """MEDIUM risk with TOTP enrolled: 200 with a challenge, next_step STEP_UP, but no cookie."""
    user = make_user()
    db.add(MFAMethod(user_id=user.id, method_type="TOTP", secret_encrypted="x", is_enabled=True))
    db.commit()
    with fixed_risk(45, "STEP_UP_MFA"):
        r = login(client, user.username)
    assert r.status_code == 200
    assert r.json()["next_step"] == "STEP_UP_MFA_REQUIRED"
    assert r.json()["challenge"]["challenge_id"]
    assert SESSION_COOKIE_NAME not in client.cookies
    assert db.query(UserSession).filter_by(user_id=user.id).count() == 0


def test_high_risk_denied_without_session(client, db, make_user):
    """HIGH risk: 403, decision DENY, LOGIN_BLOCKED_BY_RISK audit, no session row."""
    user = make_user()
    with fixed_risk(80, "DENY", ["Suspicious Ip detected (+30)"]):
        r = login(client, user.username)
    assert r.status_code == 403
    assert r.json()["detail"]["decision"] == "DENY"
    assert SESSION_COOKIE_NAME not in client.cookies
    assert db.query(UserSession).filter_by(user_id=user.id).count() == 0
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="LOGIN_BLOCKED_BY_RISK").count() == 1
