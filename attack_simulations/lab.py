"""
Lab harness for the attack simulations (Phase 7).

Safety rules enforced here:
  * Only the local lab server is accepted as a target (localhost, 127.0.0.1,
    ::1, or the in-process test client). Anything else is refused.
  * Simulated "victims" are fresh accounts named sim_<scenario>_<random>,
    created in the lab database with random passwords that exist only in
    memory and are never printed or written to results.
  * TOTP secrets, push device tokens and session cookies stay in memory.
  * Simulated attacker source addresses come from the RFC 5737 / RFC 3849
    documentation ranges via the X-Lab-Client-IP header, which the server
    honours only when LAB_MODE=true.

Outcomes are never assumed: every case result is derived from the HTTP
responses the attacker received and from the audit rows the server wrote.
"""

import secrets
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

import pyotp

from backend.auth import attempt_limits
from backend.auth.password import hash_password
from backend.config import SESSION_COOKIE_NAME
from backend.database import SessionLocal
from backend.models import AuditLog, User, UserSession
from tests.softkey import SoftKey

DEVICE_COOKIE = "adaptive_mfa_device"
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]", "testserver"}

# Documentation-range addresses (see backend/risk_engine/fixtures/lab_network.json).
# Each range is (format, first host, number of hosts); they are compared by
# identity, so each must be a distinct tuple.
HQ = ("192.0.2.{}", 10, 110)           # organisation network 192.0.2.0/25, known-good, Carson CA
REMOTE = ("192.0.2.{}", 130, 120)      # remote office 192.0.2.128/25, unlisted, Sacramento CA
SUSPICIOUS = ("198.51.100.{}", 10, 240)
THREAT = ("203.0.113.{}", 10, 240)
UNLISTED = ("2001:db8::{:x}", 1, 60000)  # IPv6 documentation range: in no list, no geolocation

# Audit events at WARNING or CRITICAL count as a detection signal.
DETECTION_SEVERITIES = {"WARNING", "CRITICAL", "HIGH"}   # HIGH: rows written before Phase 7 normalised severities


def utc_now():
    return datetime.now(timezone.utc)


def assert_local(base_url: str):
    host = (urlparse(base_url).hostname or "").lower()
    if host not in LOCAL_HOSTS:
        raise SystemExit(f"Refusing to target {host!r}: attack simulations run only against the local lab server.")


@dataclass
class Victim:
    user_id: int
    username: str
    password: str = field(repr=False)
    role: str
    profile: str                     # password_only | totp | push | webauthn
    totp_secret: str | None = field(default=None, repr=False)
    push_device: dict | None = field(default=None, repr=False)
    passkey: SoftKey | None = field(default=None, repr=False)
    home_ip: str = ""

    last_totp_step: int = -1

    def totp_now(self) -> str:
        """The code the victim's authenticator shows. A person cannot submit two
        logins in one 30-second step, so wait for the next step if the victim's
        last login used the current one (the server rejects reused steps)."""
        step = int(time.time() // 30)
        if step <= self.last_totp_step:
            time.sleep((self.last_totp_step + 1) * 30 - time.time() + 0.5)
            step = int(time.time() // 30)
        self.last_totp_step = step
        return pyotp.TOTP(self.totp_secret).now()


@dataclass
class Case:
    name: str
    description: str
    victim_profile: str
    attacker_ip: str | None
    steps: list = field(default_factory=list)
    attacker_session: bool = False
    detection_events: list = field(default_factory=list)
    time_to_detection_ms: float | None = None
    outcome: str = "NOT RUN"
    notes: list = field(default_factory=list)
    started: datetime = field(default_factory=utc_now)

    def step(self, action: str, response=None, **extra):
        entry = {"action": action, **extra}
        if response is not None:
            entry["status"] = response.status_code
            try:
                body = response.json()
            except Exception:
                body = None
            if isinstance(body, dict):
                detail = body.get("detail")
                if isinstance(detail, dict):
                    entry.update({k: detail.get(k) for k in ("message", "risk_score", "risk_level", "scope") if k in detail})
                    if detail.get("policy"):
                        entry["rules"] = detail["policy"].get("rules_applied")
                elif isinstance(detail, str):
                    entry["message"] = detail
                for k in ("risk_score", "risk_level", "next_step"):
                    if k in body:
                        entry[k] = body[k]
        self.steps.append(entry)
        return response

    def as_dict(self):
        return {
            "name": self.name, "description": self.description, "victim_profile": self.victim_profile,
            "attacker_ip": self.attacker_ip, "outcome": self.outcome,
            "attacker_obtained_session": self.attacker_session,
            "detected": bool(self.detection_events), "time_to_detection_ms": self.time_to_detection_ms,
            "detection_events": self.detection_events, "steps": self.steps, "notes": self.notes,
        }


class Lab:
    """Creates clients, victims and evidence. `client_factory(headers)` returns an httpx-style client."""

    def __init__(self, client_factory, base_url: str):
        assert_local(base_url)
        self.client_factory = client_factory
        self.base_url = base_url
        self._ip_counter = 10
        self.created_users: list[int] = []

    # ---------- clients and addresses ----------

    def next_ip(self, address_range: tuple) -> str:
        """
        A fresh address in the range. Documentation ranges are small, so addresses
        are reused; the per-address counters are cleared when an address is handed
        out, so failures from one case never leak into another. (These addresses
        belong to the harness; no real client uses them.)
        """
        self._ip_counter += 1
        fmt, first, size = address_range
        ip = fmt.format(first + self._ip_counter % size)
        for key in (f"login_fail:ip:{ip}", f"throttle:ip:{ip}", f"lock:ip:{ip}", f"register:ip:{ip}"):
            attempt_limits.reset(key)
        return ip

    def actor(self, ip: str):
        """A separate browser: its own cookie jar, its own simulated source address."""
        return self.client_factory({"X-Lab-Client-IP": ip})

    # ---------- lab checks ----------

    def lab_mode_active(self) -> bool:
        probe = self.create_victim("probe", "password_only", enroll=False)
        r = self.actor(self.next_ip(THREAT)).post("/auth/login", json={"username": probe.username, "password": probe.password})
        try:
            rules = r.json()["detail"]["policy"]["rules_applied"]
        except Exception:
            rules = []
        return r.status_code == 403 and "threat_ip_deny" in rules

    # ---------- victims ----------

    def create_victim(self, scenario: str, profile: str, role: str = "employee", enroll: bool = True,
                      history: bool = True) -> Victim:
        """A simulated employee. By default an established account: one successful
        office login two days ago, so every method is compared on equal footing."""
        username = f"sim_{scenario}_{secrets.token_hex(4)}"
        password = "Sim-" + secrets.token_urlsafe(18)
        db = SessionLocal()
        try:
            user = User(username=username, email=f"{username}@mfa-lab.org",
                        password_hash=hash_password(password), role=role, is_active=True)
            db.add(user)
            db.commit()
            uid = user.id
        finally:
            db.close()
        self.created_users.append(uid)
        victim = Victim(uid, username, password, role, profile, home_ip=self.next_ip(HQ))
        if history:
            self._seed_history(victim)
        if enroll and profile != "password_only":
            self._enroll(victim)
        return victim

    @staticmethod
    def _seed_history(v: Victim):
        from datetime import timedelta
        from backend.models import LoginAttempt
        from backend.risk_engine.geolocation import get_ip_geolocation
        geo = get_ip_geolocation(v.home_ip) or {}
        db = SessionLocal()
        try:
            db.add(LoginAttempt(user_id=v.user_id, username=v.username, source_ip=v.home_ip,
                                country_code=geo.get("country_code"), latitude=geo.get("latitude"),
                                longitude=geo.get("longitude"), risk_score=0, risk_level="LOW", decision="ALLOW",
                                authentication_method="PASSWORD", success=True,
                                created_at=utc_now() - timedelta(days=2)))
            db.commit()
        finally:
            db.close()

    def _enroll(self, v: Victim):
        """First-factor bootstrap enrollment by the victim, from the victim's own browser."""
        c = self.actor(v.home_ip)
        creds = {"username": v.username, "password": v.password}
        if v.profile == "totp":
            r = c.post("/mfa/totp/enroll", json=creds)
            r.raise_for_status()
            uri = r.json()["provisioning_uri"]
            v.totp_secret = urllib.parse.parse_qs(urllib.parse.urlparse(uri).query)["secret"][0]
            code = pyotp.TOTP(v.totp_secret).at(time.time() - 30)
            c.post("/mfa/totp/confirm", json={**creds, "code": code}).raise_for_status()
        elif v.profile == "push":
            r = c.post("/mfa/push/enroll", json=creds)
            r.raise_for_status()
            v.push_device = {"Authorization": "Bearer " + r.json()["device_token"]}
        elif v.profile == "webauthn":
            v.passkey = SoftKey()
            o = c.post("/mfa/webauthn/register/options", json=creds)
            o.raise_for_status()
            c.post("/mfa/webauthn/register/verify", json={**creds, "credential": v.passkey.register(o.json())}).raise_for_status()

    def victim_login(self, v: Victim, client=None):
        """The real user signs in from their own browser and completes their factor."""
        c = client or self.actor(v.home_ip)
        r = c.post("/auth/login", json={"username": v.username, "password": v.password})
        body = r.json()
        if r.status_code == 200 and body.get("next_step") != "AUTHENTICATED":
            self.complete_factor(c, v, body["challenge"]["challenge_id"], victim_present=True)
        return c

    def complete_factor(self, c, v: Victim, challenge_id: str, victim_present: bool, origin: str | None = None):
        """Complete the step-up with the victim's factor (used for the victim, and for relay cases)."""
        if v.profile == "totp":
            return c.post("/mfa/totp/verify", json={"challenge_id": challenge_id, "code": v.totp_now()})
        if v.profile == "push":
            p = c.post("/mfa/push/request", json={"login_challenge_id": challenge_id})
            if p.status_code != 200:
                return p
            push = p.json()
            if victim_present:
                self.actor(v.home_ip).post("/mfa/push/device/respond", headers=v.push_device, json={
                    "challenge_id": push["challenge_id"], "decision": "approve", "number_code": push["number_code"]})
            return c.post("/mfa/push/complete", json={"challenge_id": push["challenge_id"], "login_challenge_id": challenge_id})
        if v.profile == "webauthn":
            o = c.post("/mfa/webauthn/login/options", json={"username": v.username, "challenge_id": challenge_id})
            if o.status_code != 200:
                return o
            return c.post("/mfa/webauthn/login/verify", json={
                "username": v.username, "challenge_id": challenge_id,
                "credential": v.passkey.assert_(o.json(), origin=origin)})
        raise ValueError("password_only victims have no factor")

    # ---------- evidence ----------

    @staticmethod
    def has_session(c) -> bool:
        return SESSION_COOKIE_NAME in c.cookies and c.get("/auth/me").status_code == 200

    def collect(self, case: Case, victim: Victim | None, attacker_ips: list[str]):
        db = SessionLocal()
        try:
            q = db.query(AuditLog).filter(AuditLog.created_at >= case.started,
                                          AuditLog.severity.in_(DETECTION_SEVERITIES))
            conds = []
            if victim:
                conds.append(AuditLog.user_id == victim.user_id)
            if attacker_ips:
                conds.append(AuditLog.source_ip.in_(attacker_ips))
            if conds:
                from sqlalchemy import or_
                q = q.filter(or_(*conds))
            rows = q.order_by(AuditLog.id).all()
            case.detection_events = [{"event_type": r.event_type, "severity": r.severity,
                                      "at": r.created_at.isoformat()} for r in rows]
            if rows:
                first = rows[0].created_at
                first = first if first.tzinfo else first.replace(tzinfo=timezone.utc)
                case.time_to_detection_ms = round((first - case.started).total_seconds() * 1000, 1)
        finally:
            db.close()

    def finish(self, case: Case, victim: Victim | None, attacker_ips: list[str], attacker_session: bool):
        case.attacker_session = attacker_session
        self.collect(case, victim, attacker_ips)
        if attacker_session:
            case.outcome = "ATTACK SUCCEEDED" + (" (detected)" if case.detection_events else " (not detected)")
        else:
            case.outcome = "BLOCKED AND DETECTED" if case.detection_events else "BLOCKED (no alert)"
        return case

    def victim_sessions(self, victim: Victim):
        db = SessionLocal()
        try:
            return db.query(UserSession).filter_by(user_id=victim.user_id).all()
        finally:
            db.close()

    def deactivate_created_users(self):
        """Simulated accounts are disabled after a run so they cannot be used again."""
        db = SessionLocal()
        try:
            db.query(User).filter(User.id.in_(self.created_users)).update({"is_active": False}, synchronize_session=False)
            db.commit()
        finally:
            db.close()
