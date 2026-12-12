"""
Phase 4: high-risk decisions through the policy engine (no database).
"""

from backend.risk_engine.policy import decide
from backend.risk_engine.scoring import combine, make_factor, IP_VALUES, DEVICE_VALUES, LOCATION_VALUES


def risk(ip="unknown", device="unknown", location="unknown", freq=0.0, role_value=0.0):
    return combine([
        make_factor("role", "employee", role_value, "role"),
        make_factor("device", device, DEVICE_VALUES[device], "device"),
        make_factor("ip_reputation", ip, IP_VALUES[ip], "ip"),
        make_factor("location", location, LOCATION_VALUES[location], "location"),
        make_factor("frequency", "x", freq, "frequency"),
    ])


def test_high_band_is_denied():
    """Score >= 70 -> DENY, no allowed methods."""
    r = risk(ip="suspicious", device="unknown", location="impossible_travel", freq=0.5)
    assert r.score == 70
    d = decide(r, "employee", ["WEBAUTHN", "TOTP"], "PASSWORD")
    assert d.action == "DENY" and d.allowed_methods == [] and "high_risk_band" in d.rules_applied


def test_threat_ip_is_denied_even_below_70():
    """Threat IP + unknown device + impossible travel = 65 (MEDIUM) but the threat-list rule denies."""
    r = risk(ip="threat", device="unknown", location="impossible_travel")
    assert r.score == 65 and r.band == "MEDIUM"
    d = decide(r, "employee", ["WEBAUTHN"], "PASSWORD")
    assert d.action == "DENY" and d.rules_applied == ["threat_ip_deny"]


def test_maximum_risk_denied():
    r = risk(ip="threat", device="revoked", location="impossible_travel", freq=1.0, role_value=1.0)
    assert r.score == 100
    assert decide(r, "admin", ["WEBAUTHN"], "PASSWORD").action == "DENY"
