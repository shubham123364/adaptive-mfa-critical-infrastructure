"""
Experiments for the comparative evaluation (Phase 8).

E1  Login latency per method         HTTP against the running local server
E2  Risk scores for login contexts   in-process, real risk engine and policy
E3  Attack outcomes per method       in-process, the Phase 7 scenarios, under
    and policy                       three policy configurations
E4  Legitimate-user friction         in-process, synthetic workload, same
                                     three policy configurations

Every value written by these functions is measured in the run. Values that
cannot be measured here are listed in report.NOT_MEASURED instead.
"""

import statistics
import time
import urllib.parse
from contextlib import contextmanager
from datetime import timedelta
from unittest.mock import patch

import pyotp

from attack_simulations.lab import HQ, REMOTE, SUSPICIOUS, THREAT, Lab, utc_now
from attack_simulations.scenarios import SCENARIOS
from backend.auth import attempt_limits
from backend.database import SessionLocal
from backend.models import LoginAttempt, RiskEvaluation
from tests.softkey import SoftKey

POLICIES = {
    # name: (BASELINE_METHOD, STEP_UP_UNTRUSTED_DEVICE, description)
    "adaptive": ("PASSWORD", True, "Adaptive, password-only only on trusted devices at LOW risk (project default)"),
    "adaptive_original_spec": ("PASSWORD", False, "Adaptive, original specification (password-only whenever LOW)"),
    "fixed_mfa": ("MFA", True, "Fixed MFA: a factor on every login, risk engine still denies HIGH"),
}
METHODS = ["PASSWORD", "TOTP", "PUSH", "WEBAUTHN"]


@contextmanager
def policy(name):
    baseline, untrusted, _ = POLICIES[name]
    with patch("backend.routes.auth.BASELINE_METHOD", baseline), \
         patch("backend.config.STEP_UP_UNTRUSTED_DEVICE", untrusted), \
         patch("backend.config.LAB_MODE", True):
        yield


def percentile(values, pct):
    if not values:
        return None
    ordered = sorted(values)
    k = (len(ordered) - 1) * pct / 100
    lo, hi = int(k), min(int(k) + 1, len(ordered) - 1)
    return round(ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo), 2)


def age_history(user_id, days=1):
    """Move a user's earlier logins back in time (stands in for days passing between logins)."""
    db = SessionLocal()
    try:
        for row in db.query(LoginAttempt).filter_by(user_id=user_id).all():
            row.created_at = row.created_at - timedelta(days=days)
        db.commit()
    finally:
        db.close()
    attempt_limits.reset(f"login_req:user:{user_id}")


# --------------------------------------------------
# E1: LATENCY (HTTP)
# --------------------------------------------------

def latency(lab: Lab, trials: int) -> list[dict]:
    """
    End-to-end login latency as seen by a client on the same machine, per method.
    Human time (typing a code, unlocking a phone, touching a key) is NOT included:
    the factor responses are produced by software immediately.
    """
    rows = []

    def timed(fn):
        t = time.perf_counter()
        r = fn()
        return r, (time.perf_counter() - t) * 1000

    # PASSWORD: adaptive LOW path on a trusted device (the account has a passkey).
    v = lab.create_victim("eval_pw", "webauthn")
    device = lab.victim_login(v)
    for i in range(trials):
        device.post("/auth/logout")
        r, ms = timed(lambda: device.post("/auth/login", json={"username": v.username, "password": v.password}))
        ok = r.status_code == 200 and r.json().get("next_step") == "AUTHENTICATED"
        rows.append({"method": "PASSWORD", "trial": i + 1, "password_step_ms": round(ms, 2), "factor_step_ms": 0.0,
                     "total_ms": round(ms, 2), "http_requests": 1, "success": ok,
                     "risk_score": r.json().get("risk_score"), "correlation_id": r.json().get("correlation_id")})

    for method, profile in (("TOTP", "totp"), ("PUSH", "push"), ("WEBAUTHN", "webauthn")):
        for i in range(trials):
            v = lab.create_victim(f"eval_{profile}", profile)
            c = lab.actor(lab.next_ip(HQ))          # a new device: the policy asks for the factor
            r, pw_ms = timed(lambda: c.post("/auth/login", json={"username": v.username, "password": v.password}))
            body = r.json()
            cid = (body.get("challenge") or {}).get("challenge_id")
            if not cid:
                rows.append({"method": method, "trial": i + 1, "password_step_ms": round(pw_ms, 2), "factor_step_ms": None,
                             "total_ms": None, "http_requests": 1, "success": False,
                             "risk_score": body.get("risk_score") if isinstance(body, dict) else None, "correlation_id": None})
                continue
            if method == "TOTP":
                code = pyotp.TOTP(v.totp_secret).now()
                f, f_ms = timed(lambda: c.post("/mfa/totp/verify", json={"challenge_id": cid, "code": code}))
                n = 1
            elif method == "PUSH":
                t0 = time.perf_counter()
                p = c.post("/mfa/push/request", json={"login_challenge_id": cid}).json()
                lab.actor(v.home_ip).post("/mfa/push/device/respond", headers=v.push_device, json={
                    "challenge_id": p["challenge_id"], "decision": "approve", "number_code": p["number_code"]})
                f = c.post("/mfa/push/complete", json={"challenge_id": p["challenge_id"], "login_challenge_id": cid})
                f_ms, n = (time.perf_counter() - t0) * 1000, 3
            else:
                t0 = time.perf_counter()
                o = c.post("/mfa/webauthn/login/options", json={"username": v.username, "challenge_id": cid}).json()
                f = c.post("/mfa/webauthn/login/verify", json={"username": v.username, "challenge_id": cid,
                                                               "credential": v.passkey.assert_(o)})
                f_ms, n = (time.perf_counter() - t0) * 1000, 2
            rows.append({"method": method, "trial": i + 1, "password_step_ms": round(pw_ms, 2),
                         "factor_step_ms": round(f_ms, 2), "total_ms": round(pw_ms + f_ms, 2),
                         "http_requests": 1 + n, "success": f.status_code == 200 and lab.has_session(c),
                         "risk_score": body.get("risk_score"), "correlation_id": body.get("correlation_id")})

    # Server-side risk evaluation time for the same logins.
    db = SessionLocal()
    try:
        ids = [r["correlation_id"] for r in rows if r["correlation_id"]]
        lat = dict(db.query(RiskEvaluation.correlation_id, RiskEvaluation.latency_ms)
                   .filter(RiskEvaluation.correlation_id.in_(ids)).all())
    finally:
        db.close()
    for r in rows:
        r["risk_eval_ms"] = round(lat[r["correlation_id"]], 3) if r["correlation_id"] in lat else None
        r.pop("correlation_id")
    return rows


def latency_summary(rows: list[dict]) -> list[dict]:
    out = []
    for m in METHODS:
        ok = [r for r in rows if r["method"] == m and r["success"]]
        n_all = len([r for r in rows if r["method"] == m])
        tot = [r["total_ms"] for r in ok]
        out.append({
            "method": m, "trials": n_all, "successful": len(ok),
            "median_total_ms": round(statistics.median(tot), 2) if tot else None,
            "p95_total_ms": percentile(tot, 95),
            "median_password_step_ms": round(statistics.median([r["password_step_ms"] for r in ok]), 2) if ok else None,
            "median_factor_step_ms": round(statistics.median([r["factor_step_ms"] for r in ok]), 2) if ok else None,
            "median_risk_eval_ms": round(statistics.median([r["risk_eval_ms"] for r in ok if r["risk_eval_ms"] is not None]), 3) if ok else None,
            "http_requests_per_login": ok[0]["http_requests"] if ok else None,
        })
    return out


# --------------------------------------------------
# E2: RISK SCORES FOR LOGIN CONTEXTS (in-process)
# --------------------------------------------------

def risk_contexts(lab: Lab) -> list[dict]:
    rows = []

    def record(context, r):
        body = r.json()
        detail = body.get("detail") if isinstance(body.get("detail"), dict) else body
        risk, pol = detail.get("risk", {}), detail.get("policy", {})
        row = {"context": context, "status": r.status_code, "score": risk.get("score"), "band": risk.get("band"),
               "action": pol.get("action"), "required": pol.get("required"),
               "rules": ";".join(pol.get("rules_applied") or []), "latency_ms": risk.get("latency_ms")}
        for f in risk.get("factors", []):
            row[f["factor"]] = f["points"]
        rows.append(row)

    def fresh(role="employee"):
        v = lab.create_victim("eval_ctx", "webauthn", role=role)
        browser = lab.victim_login(v)        # first login: establishes trust and history at HQ
        age_history(v.user_id, days=2)
        return v, browser

    def login(c, v, password=None):
        return c.post("/auth/login", json={"username": v.username, "password": password or v.password})

    v = lab.create_victim("eval_ctx", "webauthn", history=False)
    record("First login ever, new device, organisation network", login(lab.actor(lab.next_ip(HQ)), v))

    v, b = fresh(); b.cookies.delete("adaptive_mfa_session")
    record("Trusted device, organisation network", login(b, v))
    v, b = fresh(); b.cookies.delete("adaptive_mfa_session")
    b.headers["X-Lab-Client-IP"] = lab.next_ip(REMOTE)
    record("Trusted device, remote office", login(b, v))
    v, b = fresh()
    record("New device, organisation network", login(lab.actor(lab.next_ip(HQ)), v))
    v, b = fresh()
    record("New device, remote office", login(lab.actor(lab.next_ip(REMOTE)), v))
    v, b = fresh(); b.cookies.delete("adaptive_mfa_session")
    lab.victim_login(v, b)                   # a fresh HQ login just now...
    b.cookies.delete("adaptive_mfa_session")
    b.headers["X-Lab-Client-IP"] = lab.next_ip(SUSPICIOUS)
    record("Trusted device, suspicious address minutes after an HQ login", login(b, v))
    v, b = fresh(); b.cookies.delete("adaptive_mfa_session")
    b.headers["X-Lab-Client-IP"] = lab.next_ip(THREAT)
    record("Trusted device, threat-listed address", login(b, v))
    v, b = fresh(); b.cookies.delete("adaptive_mfa_session")
    for _ in range(5):
        login(b, v, "Wrong-Password-For-Eval")
    record("Trusted device, organisation network, after 5 wrong passwords", login(b, v))
    v, b = fresh("engineer")
    record("Engineer, new device, organisation network", login(lab.actor(lab.next_ip(HQ)), v))
    v, b = fresh("administrator"); b.cookies.delete("adaptive_mfa_session")
    record("Administrator, trusted device, organisation network", login(b, v))
    return rows


# --------------------------------------------------
# E3: ATTACK OUTCOMES PER METHOD AND POLICY (in-process)
# --------------------------------------------------

def security_matrix(lab_factory) -> list[dict]:
    rows = []
    for name in POLICIES:
        with policy(name):
            lab = lab_factory()
            for scenario in ("stolen_password", "totp_phishing_relay", "brute_force", "push_bombing",
                             "unauthorized_device", "session_reuse"):
                for case in SCENARIOS[scenario](lab):
                    rows.append({"policy": name, "scenario": scenario, "case": case.name.split("/", 1)[1],
                                 "victim_method": case.victim_profile, "attacker_ip": case.attacker_ip,
                                 "attacker_obtained_session": case.attacker_session,
                                 "detected": bool(case.detection_events),
                                 "time_to_detection_ms": case.time_to_detection_ms,
                                 "detection_events": ";".join(sorted({e["event_type"] for e in case.detection_events}))})
            lab.deactivate_created_users()
    return rows


# --------------------------------------------------
# E4: LEGITIMATE-USER FRICTION (in-process, synthetic workload)
# --------------------------------------------------

WORKLOAD = [
    ("first login from a new laptop, office", "new", HQ),
    ("same device, office", "same", HQ),
    ("same device, office", "same", HQ),
    ("same device, remote office", "same", REMOTE),
    ("second browser, office", "new", HQ),
    ("second browser again, office", "same", HQ),
    ("same device, travelling (suspicious-listed region)", "same", SUSPICIOUS),
    ("same device, office", "same", HQ),
]


def friction(lab_factory, users: int) -> list[dict]:
    """
    Synthetic legitimate workload: each user (with a passkey) performs the
    WORKLOAD sequence. A day is simulated between logins by ageing history
    and clearing the burst counter. The user completes any factor asked for.
    """
    rows = []
    for name in POLICIES:
        with policy(name):
            lab = lab_factory()
            for u in range(users):
                v = lab.create_victim("eval_fr", "webauthn")
                browser = None
                for step, (label, device, net) in enumerate(WORKLOAD, 1):
                    if device == "new" or browser is None:
                        browser = lab.actor(lab.next_ip(net))
                    else:
                        browser.cookies.delete("adaptive_mfa_session")
                        browser.headers["X-Lab-Client-IP"] = lab.next_ip(net)
                    r = browser.post("/auth/login", json={"username": v.username, "password": v.password})
                    body = r.json()
                    asked = r.status_code == 200 and body.get("next_step") != "AUTHENTICATED"
                    completed = True
                    if asked:
                        f = lab.complete_factor(browser, v, body["challenge"]["challenge_id"], victim_present=True)
                        completed = f.status_code == 200
                    rows.append({"policy": name, "user": u + 1, "step": step, "context": label,
                                 "status": r.status_code, "risk_score": body.get("risk_score") if r.status_code == 200 else
                                 (body.get("detail") or {}).get("risk_score") if isinstance(body.get("detail"), dict) else None,
                                 "factor_requested": asked, "refused": r.status_code != 200,
                                 "signed_in": r.status_code == 200 and completed})
                    age_history(v.user_id, days=1)
            lab.deactivate_created_users()
    return rows


def tradeoff(security_rows, friction_rows) -> list[dict]:
    out = []
    for name, (_, _, desc) in POLICIES.items():
        sec = [r for r in security_rows if r["policy"] == name]
        fr = [r for r in friction_rows if r["policy"] == name]
        out.append({
            "policy": name, "description": desc,
            "attack_cases": len(sec), "attacks_succeeded": sum(r["attacker_obtained_session"] for r in sec),
            "legit_logins": len(fr),
            "factor_prompts_per_100_logins": round(100 * sum(r["factor_requested"] for r in fr) / len(fr), 1) if fr else None,
            "legit_logins_refused": sum(r["refused"] for r in fr),
            "legit_logins_signed_in": sum(r["signed_in"] for r in fr),
        })
    return out
