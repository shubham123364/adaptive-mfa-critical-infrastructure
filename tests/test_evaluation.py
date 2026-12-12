"""
Phase 8: the evaluation harness.

The pure helpers are checked with hand-computed values. The risk-context
experiment runs in-process against the test database, so the scores the
report quotes are re-derived on every test run rather than trusted.
"""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from attack_simulations.lab import Lab
from backend.main import app
from evaluation import charts
from evaluation.experiments import latency_summary, percentile, policy, risk_contexts, tradeoff
from evaluation.run_evaluation import md_table, write_csv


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


def test_percentile_interpolates_and_handles_empty():
    assert percentile([], 95) is None
    assert percentile([10], 95) == 10
    assert percentile([1, 2, 3, 4, 5], 50) == 3
    # rank (5-1)*0.95 = 3.8 -> 4 + 0.8*(5-4)
    assert percentile([1, 2, 3, 4, 5], 95) == 4.8


def test_latency_summary_counts_only_successful_trials():
    rows = [
        {"method": "TOTP", "success": True, "total_ms": 100.0, "password_step_ms": 80.0,
         "factor_step_ms": 20.0, "risk_eval_ms": 3.0, "http_requests": 2},
        {"method": "TOTP", "success": True, "total_ms": 120.0, "password_step_ms": 90.0,
         "factor_step_ms": 30.0, "risk_eval_ms": None, "http_requests": 2},
        {"method": "TOTP", "success": False, "total_ms": 9999.0, "password_step_ms": 1.0,
         "factor_step_ms": 1.0, "risk_eval_ms": 1.0, "http_requests": 2},
    ]
    by = {r["method"]: r for r in latency_summary(rows)}
    assert by["TOTP"]["trials"] == 3
    assert by["TOTP"]["successful"] == 2
    assert by["TOTP"]["median_total_ms"] == 110.0
    assert by["TOTP"]["median_risk_eval_ms"] == 3.0
    # Methods with no trials are reported as missing, not as zero.
    assert by["PASSWORD"]["trials"] == 0
    assert by["PASSWORD"]["median_total_ms"] is None


def test_tradeoff_rates():
    sec = [{"policy": "adaptive", "attacker_obtained_session": v} for v in (True, False, False, False)]
    fr = [{"policy": "adaptive", "factor_requested": v, "refused": False, "signed_in": True}
          for v in (True, False, False, False, False, False, False, True)]
    row = {r["policy"]: r for r in tradeoff(sec, fr)}["adaptive"]
    assert row["attacks_succeeded"] == 1 and row["attack_cases"] == 4
    assert row["factor_prompts_per_100_logins"] == 25.0
    other = {r["policy"]: r for r in tradeoff(sec, fr)}["fixed_mfa"]
    assert other["factor_prompts_per_100_logins"] is None  # no data -> not measured


def test_empty_results_are_labelled_not_measured(tmp_path: Path):
    write_csv(tmp_path / "x.csv", [])
    assert (tmp_path / "x.csv").read_text() == "NOT MEASURED\n"
    assert "NOT MEASURED" in md_table([], ["a"])
    assert charts.latency_chart([], tmp_path) is None
    assert charts.risk_context_chart([], tmp_path) is None
    assert charts.tradeoff_chart([], tmp_path) is None
    assert not list(tmp_path.glob("*.png"))


def test_risk_contexts_match_engine_weights(lab):
    with policy("adaptive"):
        rows = {r["context"]: r for r in risk_contexts(lab)}
    try:
        assert len(rows) == 10
        for r in rows.values():
            factors = sum(r[k] for k in ("role", "device", "ip_reputation", "location", "frequency"))
            assert r["score"] == min(100, round(factors)) or abs(r["score"] - factors) <= 1
            if r["status"] == 200:
                assert r["band"] == ("LOW" if r["score"] < 30 else "MEDIUM" if r["score"] < 70 else "HIGH")
        assert rows["Trusted device, organisation network"]["required"] == "PASSWORD"
        assert rows["New device, organisation network"]["rules"] == "untrusted_device_requires_mfa"
        threat = rows["Trusted device, threat-listed address"]
        assert threat["status"] == 403 and threat["rules"] == "threat_ip_deny"
        assert rows["Administrator, trusted device, organisation network"]["required"] == "MFA"
    finally:
        lab.deactivate_created_users()
