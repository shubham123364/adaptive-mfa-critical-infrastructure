
import json
import os
import secrets

from datetime import datetime, timezone
from pathlib import Path

import redis
from dotenv import load_dotenv


# Load environment variables from the project root.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(dotenv_path=PROJECT_ROOT / ".env")

REDIS_URL = os.getenv(
    "REDIS_URL",
    "redis://localhost:6379/0"
)

CHALLENGE_TTL_SECONDS = 300

CHALLENGE_PREFIX = "adaptive_mfa:login:"


redis_client = redis.Redis.from_url(
    REDIS_URL,
    decode_responses=True,
    socket_connect_timeout=3,
    socket_timeout=3,
)


def generate_login_challenge_id():
    """Generate a cryptographically secure challenge identifier."""

    return secrets.token_urlsafe(32)


def create_login_challenge(
    user_id: int,
    username: str,
    risk_score: int,
    risk_level: str,
    decision: str,
    source_ip: str | None,
    allowed_methods: list[str],
    extra: dict | None = None,
):
    """
    Create a short-lived authentication transaction.

    Passwords, OTPs, passkey credentials and session tokens
    must never be stored in this challenge.
    """

    if decision not in {"ALLOW", "STEP_UP_MFA"}:
        raise ValueError("Cannot create a challenge for a denied login")

    if not 0 <= risk_score <= 100:
        raise ValueError("Risk score must be between 0 and 100")

    if not allowed_methods:
        raise ValueError("At least one authentication method is required")

    challenge_id = generate_login_challenge_id()

    now = datetime.now(timezone.utc)

    challenge_data = {
        "challenge_id": challenge_id,
        "user_id": user_id,
        "username": username,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "decision": decision,
        "source_ip": source_ip,
        "allowed_methods": allowed_methods,
        "status": "pending",
        "created_at": now.isoformat(),
    }

    # Non-secret context (correlation id, evaluation id, location, device
    # status) carried to the factor step so the session row can record it.
    for key, value in (extra or {}).items():
        if key not in challenge_data:
            challenge_data[key] = value

    key = f"{CHALLENGE_PREFIX}{challenge_id}"

    stored = redis_client.set(
        key,
        json.dumps(challenge_data),
        ex=CHALLENGE_TTL_SECONDS,
        nx=True,
    )

    if not stored:
        raise RuntimeError("Unable to create unique login challenge")

    return {
        "challenge_id": challenge_id,
        "expires_in": CHALLENGE_TTL_SECONDS,
        "allowed_methods": allowed_methods,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "decision": decision,
    }


def get_login_challenge(challenge_id: str):
    """Retrieve a pending login challenge without consuming it."""

    if not challenge_id:
        return None

    key = f"{CHALLENGE_PREFIX}{challenge_id}"

    raw_data = redis_client.get(key)

    if not raw_data:
        return None

    try:
        data = json.loads(raw_data)
    except (json.JSONDecodeError, TypeError):
        return None

    if data.get("status") != "pending":
        return None

    return data


def consume_login_challenge(
    challenge_id: str,
    user_id: int,
):
    """
    Atomically retrieve and delete a challenge.

    The challenge is consumed only after successful factor
    verification. A second concurrent request cannot consume it.
    """

    if not challenge_id:
        return None

    key = f"{CHALLENGE_PREFIX}{challenge_id}"

    script = """
    local raw = redis.call('GET', KEYS[1])

    if not raw then
        return nil
    end

    local data = cjson.decode(raw)

    if tostring(data['user_id']) ~= ARGV[1] then
        return nil
    end

    if data['status'] ~= 'pending' then
        return nil
    end

    redis.call('DEL', KEYS[1])

    return raw
    """

    result = redis_client.eval(
        script,
        1,
        key,
        str(user_id),
    )

    if not result:
        return None

    try:
        return json.loads(result)
    except (json.JSONDecodeError, TypeError):
        return None


def delete_login_challenge(challenge_id: str):
    """Delete a pending challenge when authentication is cancelled."""

    if not challenge_id:
        return False

    key = f"{CHALLENGE_PREFIX}{challenge_id}"

    return bool(redis_client.delete(key))


def check_redis_connection():
    """Check whether Redis is reachable."""

    return redis_client.ping()
