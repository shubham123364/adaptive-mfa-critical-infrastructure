"""
Phase 6: dashboard, security monitoring and audit APIs, pages and demo seeding.

The monitoring numbers are checked against the database, by taking a
snapshot, causing known events, and comparing the difference.
"""

import pytest

from backend.config import SESSION_COOKIE_NAME
from backend.models import AuditLog, User
from backend.routes.monitoring import sanitize
from tests.conftest import TEST_PASSWORD
from tests.softkey import SoftKey
from tests.test_webauthn import passkey_login, register as register_passkey

WRONG = "Wrong-Password-123"


def password_login(client, user, password=TEST_PASSWORD):
    return client.post("/auth/login", json={"username": user.username, "password": password})


@pytest.fixture
def admin_client(new_client, make_user):
    """An administrator signed in for real: bootstrap passkey, then a passkey login."""
    c = new_client()
    admin, key = make_user(role="administrator"), SoftKey()
    assert register_passkey(c, admin, key).status_code == 200
    c.cookies.clear()
    r, _, _ = passkey_login(c, admin, key)
    assert r.status_code == 200, r.text
    return c, admin


@pytest.fixture
def employee_client(new_client, make_user, low_risk):
    c = new_client()
    user = make_user()
    assert password_login(c, user).status_code == 200
    return c, user


# --------------------------------------------------
# PERSONAL DASHBOARD
# --------------------------------------------------

def test_dashboard_requires_session(client):
    assert client.get("/dashboard/me").status_code == 401


def test_dashboard_shows_only_own_data(employee_client, new_client, make_user, low_risk):
    c, user = employee_client
    other = make_user()
    password_login(new_client(), other, WRONG)

    d = c.get("/dashboard/me").json()
    assert d["user"]["username"] == user.username and d["user"]["privileged"] is False
    assert d["counts"]["active_sessions"] == 1
    assert d["login_history"] and all(a["outcome"] for a in d["login_history"])
    assert d["login_history"][0]["outcome"] == "authenticated"
    assert len(d["risk_evaluations"]) == 1
    ids = {e["correlation_id"] for e in d["risk_evaluations"]}
    assert ids == {d["login_history"][0]["correlation_id"]}
    assert other.username not in str(d)


# --------------------------------------------------
# MONITORING STATS
# --------------------------------------------------

def test_stats_forbidden_for_employee_and_audited(employee_client, db):
    c, user = employee_client
    assert c.get("/dashboard/stats").status_code == 403
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="MONITORING_ACCESS_DENIED").count() == 1


def test_stats_reflect_real_events(admin_client, new_client, make_user, low_risk):
    c, _ = admin_client
    before = c.get("/dashboard/stats?hours=1").json()

    user = make_user()
    attacker = new_client()
    assert password_login(attacker, user, WRONG).status_code == 401
    assert password_login(new_client(), user).status_code == 200

    after = c.get("/dashboard/stats?hours=1").json()
    delta = lambda path: _get(after, path) - _get(before, path)   # noqa: E731
    assert delta("logins.attempts") == 2
    assert delta("logins.by_outcome.failed_password") == 1
    assert delta("logins.by_outcome.authenticated") == 1
    assert delta("risk.evaluations") == 1
    assert delta("risk.by_band.LOW") == 1
    assert delta("sessions.created") == 1
    assert delta("security_events.by_type.LOGIN_FAILED") == 1
    weights = {f["factor"]: f["weight"] for f in after["risk"]["factor_mean_points"]}
    assert weights == {"role": 15, "device": 20, "ip_reputation": 25, "location": 20, "frequency": 20}
    # The timeline adds up to the same attempt count.
    total = sum(b[k] for b in after["logins"]["timeline"]
                for k in ("authenticated", "step_up_required", "failed", "blocked"))
    assert total == after["logins"]["attempts"]


def _get(d, path):
    for part in path.split("."):
        d = d[part]
    return d


def test_stats_window_validation(admin_client):
    c, _ = admin_client
    assert c.get("/dashboard/stats?hours=0").status_code == 422
    assert c.get("/dashboard/stats?hours=721").status_code == 422
    assert c.get("/dashboard/stats?hours=720").json()["bucket"] == "day"


def test_stats_count_lockouts_and_risk_denials(admin_client, make_user, new_client, lab_mode):
    c, _ = admin_client
    before = c.get("/dashboard/stats?hours=1").json()
    user = make_user()
    threat = new_client()
    r = threat.post("/auth/login", json={"username": user.username, "password": TEST_PASSWORD},
                    headers={"X-Lab-Client-IP": "203.0.113.9"})
    assert r.status_code == 403
    after = c.get("/dashboard/stats?hours=1").json()
    assert _get(after, "logins.by_outcome.denied_by_risk") - _get(before, "logins.by_outcome.denied_by_risk") == 1
    rules = {r["rule"]: r["count"] for r in after["risk"]["rules_applied"]}
    assert rules.get("threat_ip_deny", 0) >= 1


# --------------------------------------------------
# AUDIT LOG
# --------------------------------------------------

def test_employee_sees_only_own_audit_events(employee_client, make_user, new_client):
    c, user = employee_client
    password_login(new_client(), make_user(), WRONG)
    r = c.get("/audit?limit=200").json()
    assert r["scope"] == "own_events"
    assert r["events"] and all(e["user_id"] == user.id for e in r["events"])


def test_admin_sees_all_and_filters(admin_client, make_user, new_client):
    c, _ = admin_client
    victim = make_user()
    password_login(new_client(), victim, WRONG)
    r = c.get(f"/audit?username={victim.username}").json()
    assert r["scope"] == "all_users"
    assert [e["event_type"] for e in r["events"]] == ["LOGIN_FAILED"]
    typed = c.get("/audit?event_type=login_failed&limit=5").json()["events"]
    assert typed and all(e["event_type"] == "LOGIN_FAILED" for e in typed)


def test_audit_paging(admin_client):
    c, _ = admin_client
    first = c.get("/audit?limit=2").json()
    assert len(first["events"]) == 2 and first["next_before_id"]
    second = c.get(f"/audit?limit=2&before_id={first['next_before_id']}").json()
    assert max(e["id"] for e in second["events"]) < min(e["id"] for e in first["events"])


def test_trace_owner_other_and_admin(employee_client, admin_client, new_client, make_user, low_risk):
    c, user = employee_client
    cid = c.get("/dashboard/me").json()["risk_evaluations"][0]["correlation_id"]

    t = c.get(f"/audit/trace/{cid}").json()
    assert t["risk_evaluation"]["username"] == user.username
    assert all(f["max_points"] > 0 for f in t["risk_evaluation"]["factors"])
    assert {"PASSWORD_VERIFIED", "AUTHENTICATION_COMPLETED"} <= {e["event_type"] for e in t["audit_events"]}

    stranger = new_client()
    assert password_login(stranger, make_user()).status_code == 200
    assert stranger.get(f"/audit/trace/{cid}").status_code == 404
    assert stranger.get("/audit/trace/00000000-0000-0000-0000-000000000000").status_code == 404

    admin, _ = admin_client
    assert admin.get(f"/audit/trace/{cid}").status_code == 200


def test_audit_details_never_expose_secret_like_keys():
    out = sanitize({"session_id": 4, "token": "x", "nested": {"device_token_digest": "y", "risk": 3},
                    "items": [{"password": "p"}]})
    assert out == {"session_id": 4, "token": "[redacted]",
                   "nested": {"device_token_digest": "[redacted]", "risk": 3},
                   "items": [{"password": "[redacted]"}]}


def test_monitoring_responses_contain_no_tokens(admin_client):
    c, _ = admin_client
    body = c.get("/dashboard/stats").text + c.get("/audit?limit=200").text + c.get("/dashboard/me").text
    assert c.cookies[SESSION_COOKIE_NAME] not in body
    assert TEST_PASSWORD not in body


# --------------------------------------------------
# PAGES
# --------------------------------------------------

@pytest.mark.parametrize("path", ["/register", "/dashboard", "/security-monitoring"])
def test_phase6_pages_use_strict_csp(client, path):
    r = client.get(path)
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    csp = r.headers["Content-Security-Policy"]
    assert "unsafe-inline" not in csp and "script-src 'self'" in csp
    assert "<script>" not in r.text and "onclick=" not in r.text and 'style="' not in r.text


@pytest.mark.parametrize("asset", ["app.css", "common.js", "register.js", "dashboard.js", "monitoring.js"])
def test_static_assets_served(client, asset):
    assert client.get(f"/static/{asset}").status_code == 200


def test_pages_do_not_use_inner_html(client):
    for asset in ("common.js", "register.js", "dashboard.js", "monitoring.js"):
        assert "innerHTML" not in client.get(f"/static/{asset}").text


# --------------------------------------------------
# DEMO ACCOUNT SEEDING
# --------------------------------------------------

def test_seed_demo_users(db, monkeypatch, capsys):
    from scripts import seed_demo_users as seed
    db.query(AuditLog).filter(AuditLog.user_id.in_(
        db.query(User.id).filter(User.username.in_([a[0] for a in seed.ACCOUNTS])))).delete(synchronize_session=False)
    db.query(User).filter(User.username.in_([a[0] for a in seed.ACCOUNTS])).delete(synchronize_session=False)
    db.commit()
    for _, _, env in seed.ACCOUNTS:
        monkeypatch.setenv(env, "Seeded-Lab-Pass-" + env[-12:-9] + "-7731")

    assert seed.main([]) == 0
    roles = {u.username: u.role for u in db.query(User).filter(User.username.like("demo_%")).all()}
    assert roles == {"demo_employee": "employee", "demo_engineer": "engineer", "demo_admin": "administrator"}
    out = capsys.readouterr().out
    assert "Seeded-Lab-Pass" not in out

    seed.main([])
    assert "unchanged" in capsys.readouterr().out

    monkeypatch.setenv("DEMO_ADMIN_PASSWORD", "password")
    with pytest.raises(SystemExit):
        seed.main(["--reset-password", "demo_admin"])


# --------------------------------------------------
# ATTACK SIMULATION RESULTS (Phase 9)
# --------------------------------------------------

def _write_run(base, name, cases):
    import json
    run = base / name
    run.mkdir(parents=True)
    (run / "results.json").write_text(json.dumps({
        "generated_at": "2026-01-01T00:00:00+00:00", "configuration": {"BASELINE_METHOD": "PASSWORD"},
        "scenarios": {"session_reuse": cases}}))


def test_simulation_results_show_latest_run(admin_client, tmp_path, monkeypatch):
    import backend.routes.monitoring as mon
    monkeypatch.setattr(mon, "SIMULATION_RESULTS_DIR", tmp_path)
    c, _ = admin_client
    assert c.get("/dashboard/simulations").json()["available"] is False

    _write_run(tmp_path, "20260101T000000Z", [
        {"name": "session_reuse/old", "outcome": "BLOCKED AND DETECTED", "attacker_obtained_session": False,
         "detected": True, "detection_events": ["X"]}])
    _write_run(tmp_path, "20260102T000000Z", [
        {"name": "session_reuse/cookie only", "outcome": "BLOCKED AND DETECTED", "attacker_obtained_session": False,
         "detected": True, "time_to_detection_ms": 4.4, "detection_events": [{"event_type": "SESSION_REUSE_DETECTED", "severity": "CRITICAL", "at": "x"}]},
        {"name": "session_reuse/full profile", "outcome": "ATTACK SUCCEEDED (detected)",
         "attacker_obtained_session": True, "detected": True, "detection_events": ["SESSION_IP_CHANGED"]},
        {"name": "session_reuse/skipped", "outcome": "NOT RUN (no trusted device)", "attacker_obtained_session": False,
         "detected": False, "detection_events": []}])
    r = c.get("/dashboard/simulations").json()
    assert r["available"] and r["run"] == "20260102T000000Z"
    assert r["totals"] == {"cases": 2, "attacker_got_in": 1, "detected": 2}
    assert [x["case"] for x in r["cases"]] == ["cookie only", "full profile", "skipped"]
    assert r["cases"][0]["time_to_detection_ms"] == 4.4
    assert r["cases"][0]["detection_events"] == ["SESSION_REUSE_DETECTED (CRITICAL)"]


def test_simulation_results_forbidden_for_employee(employee_client, db):
    c, user = employee_client
    assert c.get("/dashboard/simulations").status_code == 403
    assert db.query(AuditLog).filter_by(user_id=user.id, event_type="MONITORING_ACCESS_DENIED").count() == 1
