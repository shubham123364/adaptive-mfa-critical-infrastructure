"""
Login throttling: temporary lockout with progressive backoff (Phase 5).

Two independent limits protect the password step:

* Per username. Failures are counted per username string (hashed), whether
  or not the account exists, so the lockout behaves the same for real and
  unknown usernames and cannot be used to discover accounts. When the count
  reaches LOGIN_MAX_FAILURES inside LOGIN_FAILURE_WINDOW_SECONDS the
  username is locked for LOGIN_LOCKOUT_BASE_SECONDS. Each further lockout
  within 24 hours doubles the lock, up to LOGIN_LOCKOUT_MAX_SECONDS.
* Per source IP, across all usernames (password spraying). IP_MAX_FAILURES
  failures inside the same window lock the IP for IP_LOCKOUT_SECONDS.

While a lock is active the password is not checked at all, so a correct
guess during a lockout is indistinguishable from a wrong one.

Redis keys hold only a SHA-256 of the lower-cased username and the IP.
Settings are read from backend.config at call time so tests can change them.
"""

import hashlib
from dataclasses import dataclass

from backend import config as cfg
from backend.auth import attempt_limits

LEVEL_WINDOW_SECONDS = 24 * 60 * 60


def _uid(username: str) -> str:
    return hashlib.sha256(username.strip().lower().encode("utf-8")).hexdigest()[:32]


@dataclass
class LockState:
    locked: bool
    scope: str | None = None          # "username" | "ip"
    retry_after: int = 0


@dataclass
class FailureOutcome:
    failures: int
    lock_started: bool = False
    scope: str | None = None
    lock_seconds: int = 0
    lock_level: int = 0


def check(username: str, ip: str | None) -> LockState:
    """Is this username or IP currently locked?"""
    user_lock = f"lock:user:{_uid(username)}"
    left = attempt_limits.seconds_left(user_lock) if attempt_limits.count(user_lock) else 0
    if left:
        return LockState(True, "username", left)
    if ip:
        ip_lock = f"lock:ip:{ip}"
        left = attempt_limits.seconds_left(ip_lock) if attempt_limits.count(ip_lock) else 0
        if left:
            return LockState(True, "ip", left)
    return LockState(False)


def lock_seconds_for_level(level: int) -> int:
    base = max(int(cfg.LOGIN_LOCKOUT_BASE_SECONDS), 1)
    return min(base * (2 ** max(level - 1, 0)), int(cfg.LOGIN_LOCKOUT_MAX_SECONDS))


def record_failure(username: str, ip: str | None) -> FailureOutcome:
    """Count a failed password and start a lock when a threshold is reached."""
    uid = _uid(username)
    window = int(cfg.LOGIN_FAILURE_WINDOW_SECONDS)
    failures = attempt_limits.hit(f"throttle:user:{uid}", window)
    outcome = FailureOutcome(failures=failures)

    if failures >= int(cfg.LOGIN_MAX_FAILURES):
        level = attempt_limits.hit(f"locklevel:user:{uid}", LEVEL_WINDOW_SECONDS)
        seconds = lock_seconds_for_level(level)
        attempt_limits.set_flag(f"lock:user:{uid}", seconds, str(level))
        attempt_limits.reset(f"throttle:user:{uid}")
        outcome = FailureOutcome(failures, True, "username", seconds, level)

    if ip:
        ip_failures = attempt_limits.hit(f"throttle:ip:{ip}", window)
        if ip_failures >= int(cfg.IP_MAX_FAILURES):
            attempt_limits.set_flag(f"lock:ip:{ip}", int(cfg.IP_LOCKOUT_SECONDS))
            attempt_limits.reset(f"throttle:ip:{ip}")
            if not outcome.lock_started:
                outcome = FailureOutcome(failures, True, "ip", int(cfg.IP_LOCKOUT_SECONDS), 1)

    return outcome


def record_success(username: str) -> None:
    """A fully authenticated login clears the username's failure history."""
    uid = _uid(username)
    attempt_limits.reset(f"throttle:user:{uid}")
    attempt_limits.reset(f"locklevel:user:{uid}")


def registration_allowed(ip: str | None) -> bool:
    if not ip:
        return True
    n = attempt_limits.hit(f"register:ip:{ip}", 3600)
    return n <= int(cfg.REGISTRATIONS_PER_IP_PER_HOUR)
