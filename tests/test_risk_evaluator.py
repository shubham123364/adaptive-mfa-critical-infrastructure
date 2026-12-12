"""
Phase 4: each of the five factors evaluated against real database and
Redis state (test database only).
"""

import secrets
from datetime import datetime, timedelta, timezone

import pytest

from backend.auth import attempt_limits
from backend.auth.device_trust import hash_device_id
from backend.models import LoginAttempt, TrustedDevice
from backend.risk_engine.evaluator import evaluate_login_risk


def evaluate(db, user, ip="10.1.2.3", device_hash=None, lat=None, lon=None, country=None):
    return evaluate_login_risk(db=db, user=user, source_ip=ip, device_identifier_hash=device_hash,
                               current_latitude=lat, current_longitude=lon, country_code=country)


def success_row(db, user, ip="10.1.2.3", country=None, lat=None, lon=None, ago=timedelta(hours=1)):
    db.add(LoginAttempt(user_id=user.id, username=user.username, source_ip=ip, country_code=country,
                        latitude=lat, longitude=lon, risk_score=0, risk_level="LOW", decision="ALLOW",
                        authentication_method="PASSWORD_TOTP", success=True,
                        created_at=datetime.now(timezone.utc) - ago))
    db.commit()


def trusted_device(db, user, last_seen_ago=timedelta(hours=1), revoked=False):
    raw = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    db.add(TrustedDevice(user_id=user.id, device_identifier_hash=hash_device_id(raw), is_trusted=not revoked,
                         created_at=now - last_seen_ago, last_seen_at=now - last_seen_ago,
                         revoked_at=now if revoked else None, trusted_via="PASSWORD_TOTP"))
    db.commit()
    return hash_device_id(raw)


# ---------------------------------------------------------------- role

@pytest.mark.parametrize("role,points", [("employee", 0), ("engineer", 6), ("operator", 9), ("admin", 15), ("intern", 9)])
def test_role_factor(db, make_user, role, points):
    """employee 0, engineer 6, operator 9, admin 15, unrecognised role 9 (unknown is not trusted)."""
    assert evaluate(db, make_user(role=role)).factor("role").points == points


# ---------------------------------------------------------------- device

def test_device_missing_unknown_trusted_stale_revoked(db, make_user):
    """missing 20, unknown 20, trusted 0, stale 5, revoked 20."""
    user = make_user()
    assert evaluate(db, user).factor("device").status == "missing"
    assert evaluate(db, user, device_hash=hash_device_id("x" * 43)).factor("device").points == 20
    assert evaluate(db, user, device_hash=trusted_device(db, user)).factor("device").points == 0
    stale = evaluate(db, user, device_hash=trusted_device(db, user, last_seen_ago=timedelta(days=40))).factor("device")
    assert (stale.status, stale.points) == ("trusted_stale", 5)
    revoked = evaluate(db, user, device_hash=trusted_device(db, user, revoked=True)).factor("device")
    assert (revoked.status, revoked.points) == ("revoked", 20)


def test_device_of_another_user_is_unknown(db, make_user):
    """A device trusted by Alice is 'unknown' for Bob."""
    alice, bob = make_user(), make_user()
    h = trusted_device(db, alice)
    assert evaluate(db, bob, device_hash=h).factor("device").status == "unknown"


# ---------------------------------------------------------------- IP reputation

@pytest.mark.parametrize("ip,status,points", [
    ("203.0.113.50", "threat", 25),
    ("198.51.100.23", "suspicious", 20),
    ("192.0.2.10", "known_good", 0),
    ("192.0.2.200", "unknown", 10),
    ("10.9.9.9", "unknown", 10),
    ("127.0.0.1", "unknown", 10),
    (None, "unknown", 10),
])
def test_ip_reputation_fixtures(db, make_user, ip, status, points):
    """Fixture categories; loopback and missing IPs are unknown, not trusted."""
    f = evaluate(db, make_user(), ip=ip).factor("ip_reputation")
    assert (f.status, f.points) == (status, points)
    assert f.evidence["reputation_source"] == "lab_fixture"


def test_ip_seen_for_user_becomes_known(db, make_user):
    """An IP from a successful login in the last 30 days scores 0."""
    user = make_user()
    success_row(db, user, ip="10.20.30.40")
    assert evaluate(db, user, ip="10.20.30.40").factor("ip_reputation").status == "known_for_user"
    assert evaluate(db, user, ip="10.20.30.41").factor("ip_reputation").status == "unknown"


def test_failed_logins_do_not_make_ip_known(db, make_user):
    """Denied/failed attempts from an IP never count as history."""
    user = make_user()
    db.add(LoginAttempt(user_id=user.id, source_ip="10.5.5.5", decision="DENY", success=False))
    db.commit()
    assert evaluate(db, user, ip="10.5.5.5").factor("ip_reputation").status == "unknown"


# ---------------------------------------------------------------- location

def test_location_unknown_without_coordinates(db, make_user):
    """No coordinates (e.g. loopback) -> unknown, 10 points."""
    f = evaluate(db, make_user()).factor("location")
    assert (f.status, f.points) == ("unknown", 10)


def test_location_normal_unusual_and_impossible(db, make_user):
    """Same country -> normal 0; new country 1 day later -> unusual 12; far away 1 hour later -> impossible 20."""
    user = make_user()
    success_row(db, user, country="US", lat=33.83, lon=-118.28, ago=timedelta(days=1))
    assert evaluate(db, user, lat=38.58, lon=-121.49, country="US").factor("location").status == "normal"
    unusual = evaluate(db, user, lat=50.11, lon=8.68, country="DE").factor("location")
    assert (unusual.status, unusual.points) == ("unusual", 12)

    success_row(db, user, country="US", lat=33.83, lon=-118.28, ago=timedelta(hours=1))
    imp = evaluate(db, user, lat=1.35, lon=103.82, country="SG").factor("location")
    assert (imp.status, imp.points) == ("impossible_travel", 20)


# ---------------------------------------------------------------- frequency

def test_frequency_from_failed_attempts(db, make_user):
    """0 failures -> 0; 2 -> 8; 5+ -> 20 (shared Redis counter)."""
    user = make_user()
    assert evaluate(db, user).factor("frequency").points == 0
    for _ in range(2):
        attempt_limits.hit(f"login_fail:user:{user.id}", 900)
    assert evaluate(db, user).factor("frequency").points == 8
    for _ in range(3):
        attempt_limits.hit(f"login_fail:user:{user.id}", 900)
    f = evaluate(db, user).factor("frequency")
    assert (f.status, f.points) == ("repeated_failures", 20)


def test_frequency_from_ip_failures_and_burst(db, make_user):
    """10 failures from one IP -> 20; 10 login requests in 5 min -> 20 (burst)."""
    user = make_user()
    for _ in range(10):
        attempt_limits.hit("login_fail:ip:10.66.66.66", 900)
    assert evaluate(db, user, ip="10.66.66.66").factor("frequency").points == 20

    other = make_user()
    for _ in range(10):
        attempt_limits.hit(f"login_req:user:{other.id}", 300)
    f = evaluate(db, other).factor("frequency")
    assert (f.status, f.points) == ("burst", 20)


def test_evaluation_reports_latency(db, make_user):
    """Latency of the evaluation is measured in milliseconds."""
    r = evaluate(db, make_user())
    assert r.latency_ms is not None and r.latency_ms >= 0
