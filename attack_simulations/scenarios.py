"""
The six attack scenarios of the project brief, run against the local lab.

Each function returns a list of Case results. The outcome of every case is
derived from what actually happened (HTTP responses, session state, audit
rows), never from what the control is expected to do. Where an attack
succeeds, the result says so.
"""

from datetime import timedelta

from backend.config import SESSION_COOKIE_NAME
from backend.database import SessionLocal
from backend.models import TrustedDevice, UserSession
from tests.softkey import SoftKey

from attack_simulations.lab import (DEVICE_COOKIE, HQ, REMOTE, SUSPICIOUS, THREAT, UNLISTED, Case, Lab,
                                    utc_now)

PROFILES = ["password_only", "totp", "push", "webauthn"]
LURE_ORIGIN = "http://mfa-lab-login.test"   # origin a relaying page would have; never served anywhere


def _login(c, v, password=None):
    return c.post("/auth/login", json={"username": v.username, "password": password or v.password})


def _challenge(r):
    try:
        body = r.json()
    except Exception:
        return None
    return (body.get("challenge") or {}).get("challenge_id") if r.status_code == 200 else None


# --------------------------------------------------
# 1. STOLEN PASSWORD
# --------------------------------------------------

def stolen_password(lab: Lab) -> list[Case]:
    """The attacker knows the victim's password but has none of the victim's factors or devices."""
    cases = []
    locations = [("insider (organisation network)", HQ), ("external unlisted address", UNLISTED),
                 ("suspicious-listed address", SUSPICIOUS), ("threat-listed address", THREAT)]
    for profile in PROFILES:
        v = lab.create_victim("stolenpw", profile)
        lab.victim_login(v)                       # the real user signed in from HQ moments ago
        for label, template in locations:
            ip = lab.next_ip(template)
            case = Case(f"stolen_password/{profile}/{label}",
                        f"Correct password, new device, from an {label}.", profile, ip)
            a = lab.actor(ip)
            r = case.step("login with stolen password", _login(a, v))
            cid = _challenge(r)
            if cid and not lab.has_session(a):
                if profile == "totp":
                    case.step("guess a TOTP code", a.post("/mfa/totp/verify", json={"challenge_id": cid, "code": "123456"}))
                elif profile == "push":
                    p = case.step("request push (victim does not approve)", a.post("/mfa/push/request", json={"login_challenge_id": cid}))
                    if p.status_code == 200:
                        case.step("try to complete unapproved push", a.post("/mfa/push/complete", json={
                            "challenge_id": p.json()["challenge_id"], "login_challenge_id": cid}))
                elif profile == "webauthn":
                    o = a.post("/mfa/webauthn/login/options", json={"username": v.username, "challenge_id": cid})
                    if o.status_code == 200:
                        case.step("sign with attacker's own authenticator", a.post("/mfa/webauthn/login/verify", json={
                            "username": v.username, "challenge_id": cid, "credential": SoftKey().assert_(o.json())}))
            cases.append(lab.finish(case, v, [ip], lab.has_session(a)))

        # Account takeover attempt: enroll the attacker's own passkey with the stolen password.
        ip = lab.next_ip(UNLISTED)
        case = Case(f"stolen_password/{profile}/enroll attacker passkey",
                    "Stolen password used to register the attacker's own passkey, then sign in with it.", profile, ip)
        a, key = lab.actor(ip), SoftKey()
        creds = {"username": v.username, "password": v.password}
        o = case.step("passkey registration options", a.post("/mfa/webauthn/register/options", json=creds))
        if o.status_code == 200:
            reg = case.step("register attacker passkey", a.post("/mfa/webauthn/register/verify",
                                                                json={**creds, "credential": key.register(o.json())}))
            if reg.status_code == 200:
                a.cookies.clear()
                cid = _challenge(case.step("login with stolen password", _login(a, v)))
                if cid:
                    lo = a.post("/mfa/webauthn/login/options", json={"username": v.username, "challenge_id": cid})
                    if lo.status_code == 200:
                        case.step("sign in with attacker passkey", a.post("/mfa/webauthn/login/verify", json={
                            "username": v.username, "challenge_id": cid, "credential": key.assert_(lo.json())}))
        if profile == "password_only":
            case.notes.append("Victim had no factor enrolled: the first-factor bootstrap rule applies (documented limitation).")
        cases.append(lab.finish(case, v, [ip], lab.has_session(a)))
    return cases


# --------------------------------------------------
# 2. BRUTE FORCE AND PASSWORD SPRAYING
# --------------------------------------------------

def brute_force(lab: Lab) -> list[Case]:
    cases = []
    for profile, correct_at in (("totp", 13), ("password_only", 13), ("password_only", 6)):
        v = lab.create_victim("brute", profile)
        ip = lab.next_ip(UNLISTED)
        case = Case(f"brute_force/{profile}/correct guess at attempt {correct_at}",
                    f"Online guessing from one address; the correct password is guessed on attempt {correct_at}.",
                    profile, ip)
        a = lab.actor(ip)
        statuses = []
        for i in range(1, correct_at + 1):
            pw = v.password if i == correct_at else f"Guess-{i:03d}-Wrong-Pass"
            r = _login(a, v, pw)
            statuses.append(r.status_code)
            if i == correct_at:
                case.step(f"attempt {i} (correct password)", r)
        case.steps.insert(0, {"action": f"{correct_at - 1} wrong guesses", "statuses": statuses[:-1],
                              "first_429_at_attempt": statuses.index(429) + 1 if 429 in statuses else None})
        cases.append(lab.finish(case, v, [ip], lab.has_session(a)))

    # Spraying: one common password against many accounts from one address, then the right one.
    victims = [lab.create_victim("spray", "password_only", enroll=False) for _ in range(5)]
    ip = lab.next_ip(UNLISTED)
    case = Case("brute_force/password spraying", "One guessed password tried against 35 usernames from one "
                "address, then the correct password for one real account.", "password_only", ip)
    a = lab.actor(ip)
    names = [v.username for v in victims] + [f"sim_spray_absent_{i}" for i in range(30)]
    statuses = [a.post("/auth/login", json={"username": n, "password": "Winter-Season-2026!"}).status_code for n in names]
    case.steps.append({"action": "spray 35 usernames", "statuses": statuses,
                       "first_429_at_attempt": statuses.index(429) + 1 if 429 in statuses else None})
    case.step("correct password for a real account", _login(a, victims[0]))
    cases.append(lab.finish(case, victims[0], [ip], lab.has_session(a)))
    return cases


# --------------------------------------------------
# 3. TOTP PHISHING SIMULATION (REAL-TIME RELAY)
# --------------------------------------------------

def realtime_relay(lab: Lab) -> list[Case]:
    """
    Simulates an adversary-in-the-middle relay without any web page: the
    attacker holds a captured password, starts a login, and the victim's
    live factor response is relayed into the attacker's session within its
    validity window. For WebAuthn the victim's authenticator signs for the
    origin the victim's browser is on (the relay's origin), as a real
    browser would.
    """
    cases = []
    for profile, template in (("totp", SUSPICIOUS), ("push", SUSPICIOUS), ("webauthn", SUSPICIOUS), ("totp", THREAT)):
        v = lab.create_victim("relay", profile)
        lab.victim_login(v)
        ip = lab.next_ip(template)
        where = "suspicious-listed" if template is SUSPICIOUS else "threat-listed"
        case = Case(f"totp_phishing_relay/{profile}/{where}",
                    f"Captured password plus the victim's live {profile} response relayed from a {where} address.",
                    profile, ip)
        a = lab.actor(ip)
        cid = _challenge(case.step("login with captured password", _login(a, v)))
        if cid:
            origin = LURE_ORIGIN if profile == "webauthn" else None
            case.step(f"relay victim's {profile} response", lab.complete_factor(a, v, cid, victim_present=True, origin=origin))
        if profile == "push":
            case.notes.append("Number matching does not stop a real-time relay: the relay can show the number to the victim.")
        if profile == "webauthn":
            case.notes.append(f"Assertion was bound to origin {LURE_ORIGIN}; the server accepts only its own origin.")
        cases.append(lab.finish(case, v, [ip], lab.has_session(a)))
    return cases


# --------------------------------------------------
# 4. PUSH BOMBING (MFA FATIGUE)
# --------------------------------------------------

def push_bombing(lab: Lab) -> list[Case]:
    v = lab.create_victim("bomb", "push")
    lab.victim_login(v)
    ip = lab.next_ip(UNLISTED)
    case = Case("push_bombing/fatigued victim", "Attacker with the password sends repeated push requests; the "
                "fatigued victim taps approve on everything without the number.", "push", ip)
    a = lab.actor(ip)
    requests, pending = [], []
    for i in range(8):
        cid = _challenge(_login(a, v))
        if not cid:
            requests.append("login refused")
            continue
        p = a.post("/mfa/push/request", json={"login_challenge_id": cid})
        requests.append(p.status_code)
        if p.status_code == 200:
            pending.append((p.json()["challenge_id"], cid))
    case.steps.append({"action": "8 push requests", "statuses": requests})

    device = lab.actor(v.home_ip)
    seen = device.get("/mfa/push/device/pending", headers=v.push_device).json().get("challenges", [])
    approvals = [device.post("/mfa/push/device/respond", headers=v.push_device,
                             json={"challenge_id": c["challenge_id"], "decision": "approve"}).status_code for c in seen]
    guesses = [device.post("/mfa/push/device/respond", headers=v.push_device,
                           json={"challenge_id": c["challenge_id"], "decision": "approve", "number_code": "000000"}).status_code
               for c in seen for _ in range(3)]
    case.steps.append({"action": "victim approves without number", "pending_seen": len(seen), "statuses": approvals})
    case.steps.append({"action": "victim approves with a guessed number (3x each)", "statuses": guesses})
    completes = [a.post("/mfa/push/complete", json={"challenge_id": pc, "login_challenge_id": lc}).status_code
                 for pc, lc in pending]
    case.steps.append({"action": "attacker tries to complete each request", "statuses": completes})
    cases = [lab.finish(case, v, [ip], lab.has_session(a))]
    return cases


# --------------------------------------------------
# 5. UNAUTHORIZED DEVICE
# --------------------------------------------------

def unauthorized_device(lab: Lab) -> list[Case]:
    cases = []
    # No prior history: the victim's first login steps up, so their browser becomes a trusted device.
    v = lab.create_victim("device", "webauthn", history=False)
    victim_browser = lab.victim_login(v)
    stolen_device_cookie = victim_browser.cookies.get(DEVICE_COOKIE)

    for label, template in (("organisation network", HQ), ("remote office network", REMOTE)):
        ip = lab.next_ip(template)
        case = Case(f"unauthorized_device/new device/{label}",
                    f"Password plus an unknown device on the {label}.", "webauthn", ip)
        a = lab.actor(ip)
        case.step("login from unknown device", _login(a, v))
        cases.append(lab.finish(case, v, [ip], lab.has_session(a)))

    admin = lab.create_victim("device", "webauthn", role="administrator", history=False)
    lab.victim_login(admin)
    ip = lab.next_ip(HQ)
    case = Case("unauthorized_device/new device/privileged account", "Administrator password plus an unknown "
                "device on the organisation network.", "webauthn (administrator)", ip)
    a = lab.actor(ip)
    case.step("login from unknown device", _login(a, admin))
    cases.append(lab.finish(case, admin, [ip], lab.has_session(a)))

    ip = lab.next_ip(HQ)
    case = Case("unauthorized_device/copied device cookie", "Password plus a copy of the victim's device "
                "identifier cookie (browser-profile theft).", "webauthn", ip)
    a = lab.actor(ip)
    a.cookies.set(DEVICE_COOKIE, stolen_device_cookie)
    case.step("login presenting copied device cookie", _login(a, v))
    case.notes.append("The device cookie is a familiarity signal, not cryptographic device identity (documented limitation).")
    cases.append(lab.finish(case, v, [ip], lab.has_session(a)))

    # The victim notices and revokes the device; the copied cookie is now revoked.
    db = SessionLocal()
    try:
        row = db.query(TrustedDevice.id).filter_by(user_id=v.user_id).order_by(TrustedDevice.id.desc()).first()
    finally:
        db.close()
    if row is None:
        case = Case("unauthorized_device/revoked device cookie", "Skipped: the victim had no trusted device to revoke.",
                    "webauthn", None)
        cases.append(case)            # outcome stays NOT RUN
        return cases
    device_id = row[0]
    victim_browser = lab.victim_login(v)
    revoke = victim_browser.post(f"/devices/{device_id}/revoke")
    ip = lab.next_ip(HQ)
    case = Case("unauthorized_device/revoked device cookie", "Password plus the copied device cookie after the "
                "victim revoked that device.", "webauthn", ip)
    case.steps.append({"action": "victim revokes the device", "status": revoke.status_code})
    a = lab.actor(ip)
    a.cookies.set(DEVICE_COOKIE, stolen_device_cookie)
    case.step("login presenting revoked device cookie", _login(a, v))
    cases.append(lab.finish(case, v, [ip], lab.has_session(a)))
    return cases


# --------------------------------------------------
# 6. SESSION REUSE (HIJACKING)
# --------------------------------------------------

def session_reuse(lab: Lab) -> list[Case]:
    cases = []

    def victim_session(v):
        c = lab.victim_login(v)
        return c, c.cookies.get(SESSION_COOKIE_NAME), c.cookies.get(DEVICE_COOKIE)

    def replay(a, session, device=None):
        a.cookies.set(SESSION_COOKIE_NAME, session)
        if device:
            a.cookies.set(DEVICE_COOKIE, device)
        return a.get("/auth/me")

    v = lab.create_victim("session", "webauthn")

    c, s, d = victim_session(v)
    ip = lab.next_ip(UNLISTED)
    case = Case("session_reuse/cookie only", "Stolen session cookie replayed from another browser.", "webauthn", ip)
    a = lab.actor(ip)
    case.step("replay session cookie", replay(a, s))
    case.step("victim's own next request", c.get("/auth/me"))
    cases.append(lab.finish(case, v, [ip], a.get("/auth/me").status_code == 200))

    c, s, d = victim_session(v)
    c.post("/auth/logout")
    ip = lab.next_ip(UNLISTED)
    case = Case("session_reuse/after logout", "Session cookie and device cookie replayed after the victim logged out.", "webauthn", ip)
    a = lab.actor(ip)
    case.step("replay after logout", replay(a, s, d))
    cases.append(lab.finish(case, v, [ip], a.get("/auth/me").status_code == 200))

    c, s, d = victim_session(v)
    ip = lab.next_ip(THREAT)
    case = Case("session_reuse/full profile from threat address", "Both cookies copied (browser-profile theft) "
                "and used from a threat-listed address.", "webauthn", ip)
    a = lab.actor(ip)
    case.step("replay both cookies", replay(a, s, d))
    cases.append(lab.finish(case, v, [ip], a.get("/auth/me").status_code == 200))

    c, s, d = victim_session(v)
    ip = lab.next_ip(UNLISTED)
    case = Case("session_reuse/full profile from unlisted address", "Both cookies copied and used from an "
                "ordinary unlisted address.", "webauthn", ip)
    a = lab.actor(ip)
    case.step("replay both cookies", replay(a, s, d))
    case.notes.append("Copying the whole browser profile defeats cookie-based binding (documented limitation); "
                      "the network change is logged.")
    cases.append(lab.finish(case, v, [ip], a.get("/auth/me").status_code == 200))

    c, s, d = victim_session(v)
    db = SessionLocal()
    try:
        row = db.query(UserSession).filter_by(user_id=v.user_id).order_by(UserSession.id.desc()).first()
        row.last_seen_at = utc_now() - timedelta(minutes=31)
        db.commit()
    finally:
        db.close()
    ip = v.home_ip
    case = Case("session_reuse/idle session", "Both cookies replayed after the session sat idle for 31 minutes "
                "(idle time simulated in the database).", "webauthn", ip)
    a = lab.actor(ip)
    case.step("replay idle session", replay(a, s, d))
    cases.append(lab.finish(case, v, [], a.get("/auth/me").status_code == 200))
    return cases


SCENARIOS = {
    "stolen_password": stolen_password,
    "brute_force": brute_force,
    "totp_phishing_relay": realtime_relay,
    "push_bombing": push_bombing,
    "unauthorized_device": unauthorized_device,
    "session_reuse": session_reuse,
}
