"""
Phase 7: the attack simulations, run in-process against the test database.

These assertions record what the simulations observe with the default
configuration. Where an attack succeeds, the test says so explicitly: those
are the documented limitations, not hidden failures.
"""

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from attack_simulations.lab import Lab
from attack_simulations.run_all import run, summary_markdown
from attack_simulations.scenarios import SCENARIOS
from backend.main import app


@pytest.fixture
def lab(lab_mode):
    clients = []

    def factory(headers):
        c = TestClient(app, headers=headers)
        clients.append(c)
        return c

    yield Lab(factory, "http://testserver")
    for c in clients:
        c.close()


def outcomes(results, scenario):
    return {c["name"].split("/", 1)[1]: c for c in results["scenarios"][scenario]}


def test_refuses_non_local_targets():
    with pytest.raises(SystemExit):
        Lab(lambda h: None, "https://example.com")


def test_all_scenarios(lab):
    results = run(lab, list(SCENARIOS))
    assert results["lab_mode_active"] is True and "error" not in results

    sp = outcomes(results, "stolen_password")
    succeeded = {k for k, c in sp.items() if c["attacker_obtained_session"]}
    # A password-only account is exposed to a stolen password used from the office network
    # (LOW risk, no factor to ask for) and to the first-factor bootstrap gap. Accounts with a
    # factor are not.
    assert succeeded == {"password_only/insider (organisation network)", "password_only/enroll attacker passkey"}
    for profile in ("totp", "push", "webauthn"):
        assert sp[f"{profile}/enroll attacker passkey"]["outcome"] == "BLOCKED AND DETECTED"
        assert sp[f"{profile}/insider (organisation network)"]["attacker_obtained_session"] is False
        assert "LOGIN_BLOCKED_BY_RISK" in {e["event_type"] for e in sp[f"{profile}/threat-listed address"]["detection_events"]}

    bf = outcomes(results, "brute_force")
    assert not any(c["attacker_obtained_session"] for c in bf.values())
    assert bf["totp/correct guess at attempt 13"]["steps"][0]["first_429_at_attempt"] == 11
    assert "SOURCE_IP_TEMPORARILY_LOCKED" in {e["event_type"] for e in bf["password spraying"]["detection_events"]}

    relay = outcomes(results, "totp_phishing_relay")
    assert relay["totp/suspicious-listed"]["attacker_obtained_session"] is True      # TOTP is phishable
    assert relay["push/suspicious-listed"]["attacker_obtained_session"] is True      # so is push with number matching
    assert relay["webauthn/suspicious-listed"]["attacker_obtained_session"] is False # origin-bound
    assert relay["totp/threat-listed"]["attacker_obtained_session"] is False

    bomb = outcomes(results, "push_bombing")["fatigued victim"]
    assert bomb["attacker_obtained_session"] is False
    assert "PUSH_BOMBING_SUSPECTED" in {e["event_type"] for e in bomb["detection_events"]}

    dev = outcomes(results, "unauthorized_device")
    assert {k for k, c in dev.items() if c["attacker_obtained_session"]} == {"copied device cookie"}

    sess = outcomes(results, "session_reuse")
    assert {k for k, c in sess.items() if c["attacker_obtained_session"]} == {"full profile from unlisted address"}
    assert "SESSION_REUSE_DETECTED" in {e["event_type"] for e in sess["cookie only"]["detection_events"]}

    md = summary_markdown(results)
    assert "ATTACK SUCCEEDED" in md and "Totals" in md


def test_original_specification_lets_insider_in(lab):
    """With the untrusted-device rule off (the original spec), a stolen password from the
    organisation network on a new device gets a password-only session: the Phase 7 finding."""
    with patch("backend.config.STEP_UP_UNTRUSTED_DEVICE", False):
        cases = {c.name.split("/", 1)[1]: c for c in SCENARIOS["unauthorized_device"](lab)}
    assert cases["new device/organisation network"].attacker_session is True
    assert cases["new device/organisation network"].detection_events == []
    assert cases["new device/remote office network"].attacker_session is False


def test_results_contain_no_secrets(lab):
    import json
    results = run(lab, ["session_reuse"])
    text = json.dumps(results)
    for word in ("password\":", "Sim-", "device_token", "adaptive_mfa_session="):
        assert word not in text
