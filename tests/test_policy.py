"""
Phase 4: adaptive policy decisions (no database).
"""

import pytest

from backend.risk_engine.policy import decide
from backend.risk_engine.scoring import RiskResult, combine, make_factor, DEVICE_VALUES


def at(score, device="trusted"):
    """A risk result with the given score; the device factor is trusted unless stated."""
    factors = [make_factor("device", device, DEVICE_VALUES[device], f"device {device}")] if device else []
    return RiskResult(score=score, decision="", reasons=[], factors=factors)


@pytest.mark.parametrize("score,action", [(29, "ALLOW"), (30, "STEP_UP"), (69, "STEP_UP"), (70, "DENY")])
def test_boundaries_drive_the_action(score, action):
    """29 allow / 30 step-up / 69 step-up / 70 deny."""
    assert decide(at(score), "employee", ["TOTP"], "PASSWORD").action == action


def test_low_risk_employee_password_only():
    """Trusted device at LOW risk: password alone (baseline policy)."""
    d = decide(at(10), "employee", ["TOTP"], "PASSWORD")
    assert (d.action, d.required, d.allowed_methods) == ("ALLOW", "PASSWORD", ["PASSWORD"])


@pytest.mark.parametrize("device", ["unknown", "missing"])
def test_untrusted_device_needs_enrolled_factor_even_at_low(device):
    """Phase 7 rule: an account with a factor must use it on an untrusted device, whatever the score."""
    d = decide(at(20, device), "employee", ["WEBAUTHN", "TOTP"], "PASSWORD")
    assert (d.action, d.required) == ("ALLOW", "MFA")
    assert d.allowed_methods == ["WEBAUTHN", "TOTP"] and "untrusted_device_requires_mfa" in d.rules_applied


def test_untrusted_device_without_factor_keeps_password_baseline():
    d = decide(at(20, "missing"), "employee", [], "PASSWORD")
    assert d.required == "PASSWORD"


def test_untrusted_device_rule_can_be_switched_off():
    from unittest.mock import patch
    with patch("backend.config.STEP_UP_UNTRUSTED_DEVICE", False):
        d = decide(at(20, "missing"), "employee", ["TOTP"], "PASSWORD")
    assert d.required == "PASSWORD"


def test_low_risk_employee_fixed_mfa_policy():
    d = decide(at(10), "employee", ["TOTP"], "MFA")
    assert (d.required, d.allowed_methods) == ("MFA", ["TOTP"])


def test_privileged_always_needs_mfa_even_at_zero():
    """Admin at score 0 still needs a factor (mandatory rule)."""
    d = decide(at(0), "admin", ["TOTP"], "PASSWORD")
    assert d.required == "MFA" and d.allowed_methods == ["TOTP"] and "privileged_requires_mfa" in d.rules_applied


def test_privileged_step_up_requires_strong_factor():
    """Admin at MEDIUM: only WebAuthn/push offered; TOTP-only admin is denied."""
    d = decide(at(40), "admin", ["TOTP", "WEBAUTHN"], "PASSWORD")
    assert (d.action, d.required, d.allowed_methods) == ("STEP_UP", "STRONG_MFA", ["WEBAUTHN"])
    assert decide(at(40), "admin", ["TOTP"], "PASSWORD").action == "DENY"


def test_employee_step_up_no_downgrade():
    """Employee at MEDIUM with passkey + TOTP is offered only the passkey."""
    d = decide(at(40), "employee", ["TOTP", "WEBAUTHN", "PUSH"], "PASSWORD")
    assert d.allowed_methods == ["WEBAUTHN", "PUSH"] and "no_downgrade_to_totp" in d.rules_applied
    assert decide(at(40), "employee", ["TOTP"], "PASSWORD").allowed_methods == ["TOTP"]


def test_revoked_device_forces_step_up_at_low_score():
    """A revoked device at a LOW total still triggers step-up."""
    r = combine([make_factor("device", "revoked", DEVICE_VALUES["revoked"], "Revoked device")])
    assert r.band == "LOW"
    d = decide(r, "employee", ["TOTP"], "PASSWORD")
    assert d.action == "STEP_UP" and "revoked_device_step_up" in d.rules_applied
