"""
Phase 4: scoring model unit tests (no database).

R = min(100, sum w_i * f_i); bands LOW 0-29, MEDIUM 30-69, HIGH 70-100.
"""

import pytest

from backend.risk_engine.scoring import (
    WEIGHTS, band_for, combine, make_factor,
    ROLE_VALUES, DEVICE_VALUES, IP_VALUES, LOCATION_VALUES,
)


def factors(role="employee", device="trusted", ip="known_for_user", location="normal", freq=0.0):
    return [
        make_factor("role", role, ROLE_VALUES[role], "role"),
        make_factor("device", device, DEVICE_VALUES[device], "device"),
        make_factor("ip_reputation", ip, IP_VALUES[ip], "ip"),
        make_factor("location", location, LOCATION_VALUES[location], "location"),
        make_factor("frequency", "x", freq, "frequency"),
    ]


def test_weights_match_specification():
    """Maximum points: role 15, device 20, IP 25, location 20, frequency 20 (total 100)."""
    assert WEIGHTS == {"role": 15, "device": 20, "ip_reputation": 25, "location": 20, "frequency": 20}
    assert sum(WEIGHTS.values()) == 100


@pytest.mark.parametrize("score,band", [(0, "LOW"), (29, "LOW"), (30, "MEDIUM"), (69, "MEDIUM"), (70, "HIGH"), (100, "HIGH")])
def test_band_boundaries(score, band):
    """Exact thresholds: 29 LOW / 30 MEDIUM, 69 MEDIUM / 70 HIGH."""
    assert band_for(score) == band


def test_normal_login_scores_zero():
    """Employee, trusted device, known IP, usual location, normal frequency -> 0, LOW, ALLOW."""
    r = combine(factors())
    assert (r.score, r.band, r.decision) == (0, "LOW", "ALLOW")
    assert r.reasons == ["No risk indicators detected"]


def test_unknown_device_alone_is_low_but_with_unknown_location_is_medium():
    """Unknown device 20 -> LOW; + unknown location 10 -> 30 MEDIUM (Demo 2)."""
    assert combine(factors(device="unknown")).score == 20
    r = combine(factors(device="unknown", location="unknown"))
    assert (r.score, r.band) == (30, "MEDIUM")


def test_contributions_are_reported_per_factor():
    """Every factor reports its points; reasons list only non-zero contributions."""
    r = combine(factors(role="privileged", device="missing", ip="suspicious"))
    assert r.contributions() == {"role": 15, "device": 20, "ip_reputation": 20, "location": 0, "frequency": 0}
    assert r.score == 55 and len(r.reasons) == 3


def test_all_maximum_signals_cap_at_100():
    """Every factor at its maximum gives exactly 100."""
    r = combine(factors(role="privileged", device="revoked", ip="threat", location="impossible_travel", freq=1.0))
    assert r.score == 100 and r.band == "HIGH" and r.decision == "DENY"


def test_three_strong_signals_reach_high_with_frequency():
    """Threat IP 25 + unknown device 20 + unusual location 12 + 5 failures 20 = 77 -> HIGH."""
    r = combine(factors(device="unknown", ip="threat", location="unusual", freq=1.0))
    assert (r.score, r.band) == (77, "HIGH")


def test_missing_context_is_not_trusted():
    """Missing device / unknown IP / unknown location each add points (never 0)."""
    for f in (make_factor("device", "missing", DEVICE_VALUES["missing"], ""),
              make_factor("ip_reputation", "unknown", IP_VALUES["unknown"], ""),
              make_factor("location", "unknown", LOCATION_VALUES["unknown"], "")):
        assert f.points > 0


def test_factor_value_is_clamped():
    """Normalized values outside [0,1] are clamped."""
    assert make_factor("frequency", "x", 3.0, "").points == 20
    assert make_factor("frequency", "x", -1.0, "").points == 0
