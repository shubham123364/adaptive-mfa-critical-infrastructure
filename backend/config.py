"""
Central configuration for the Adaptive MFA application.

All secrets come from environment variables (loaded from the project-root
.env file). Nothing secret is hardcoded here. See .env.example.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[1]

# Existing environment variables win over .env (load_dotenv default),
# which lets the test suite point the app at a separate test database.
load_dotenv(dotenv_path=PROJECT_ROOT / ".env")


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


# --- Core services -------------------------------------------------------
DATABASE_URL = os.getenv("DATABASE_URL")
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

# --- Sessions ------------------------------------------------------------
SESSION_COOKIE_NAME = "adaptive_mfa_session"
SESSION_DURATION_SECONDS = _int("SESSION_DURATION_SECONDS", 8 * 60 * 60)
# Local HTTP demo only. Set to true for any HTTPS deployment.
SESSION_COOKIE_SECURE = _bool("SESSION_COOKIE_SECURE", False)
# A session unused for this long is revoked (idle timeout).
SESSION_IDLE_TIMEOUT_SECONDS = _int("SESSION_IDLE_TIMEOUT_SECONDS", 30 * 60)

# --- Login throttling (Phase 5) ------------------------------------------
# Per username (known or not): this many failed passwords in the window
# locks that username temporarily. Each further lockout within 24 h
# doubles the lock, up to the maximum (progressive backoff).
LOGIN_MAX_FAILURES = _int("LOGIN_MAX_FAILURES", 10)
LOGIN_FAILURE_WINDOW_SECONDS = _int("LOGIN_FAILURE_WINDOW_SECONDS", 15 * 60)
LOGIN_LOCKOUT_BASE_SECONDS = _int("LOGIN_LOCKOUT_BASE_SECONDS", 60)
LOGIN_LOCKOUT_MAX_SECONDS = _int("LOGIN_LOCKOUT_MAX_SECONDS", 15 * 60)
# Per source IP, across all usernames (password spraying / stuffing).
IP_MAX_FAILURES = _int("IP_MAX_FAILURES", 30)
IP_LOCKOUT_SECONDS = _int("IP_LOCKOUT_SECONDS", 15 * 60)
# Account registrations allowed per source IP per hour.
REGISTRATIONS_PER_IP_PER_HOUR = _int("REGISTRATIONS_PER_IP_PER_HOUR", 10)

# --- Adaptive policy -----------------------------------------------------
# Authentication required for a LOW-risk, non-privileged login.
#   PASSWORD : password alone is sufficient at LOW risk (adaptive baseline)
#   MFA      : any enrolled factor is always required (fixed-MFA policy)
BASELINE_METHOD = os.getenv("BASELINE_METHOD", "PASSWORD").strip().upper()
if BASELINE_METHOD not in {"PASSWORD", "MFA"}:
    BASELINE_METHOD = "PASSWORD"

# Phase 7 finding: with the specified weights an unknown device alone scores
# 20 (LOW), so a stolen password from the organisation network would get a
# password-only session. When true, an account that has a factor enrolled
# must use it on any device that is not yet trusted, whatever the score.
# Accounts with no factor are unaffected. Set false to reproduce the
# original specification exactly.
STEP_UP_UNTRUSTED_DEVICE = _bool("STEP_UP_UNTRUSTED_DEVICE", True)

PRIVILEGED_ROLES = {"admin", "administrator", "superadmin", "security_admin"}

# --- Laboratory mode -----------------------------------------------------
# When true, the login endpoint honours an X-Lab-Client-IP header so the
# demo can simulate logins from the fixture networks (suspicious IP,
# remote office, ...). NEVER enable outside the isolated lab.
LAB_MODE = _bool("LAB_MODE", False)

# --- WebAuthn ------------------------------------------------------------
WEBAUTHN_RP_ID = os.getenv("WEBAUTHN_RP_ID", "localhost")
WEBAUTHN_RP_NAME = os.getenv("WEBAUTHN_RP_NAME", "Adaptive MFA")
WEBAUTHN_ORIGIN = os.getenv("WEBAUTHN_ORIGIN", "http://localhost:8000")
