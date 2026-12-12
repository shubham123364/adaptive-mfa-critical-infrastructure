
import json
import os
import secrets

import redis
from dotenv import load_dotenv

load_dotenv()

redis_client = redis.Redis.from_url(
    os.getenv("REDIS_URL", "redis://localhost:6379/0"),
    decode_responses=True
)

CHALLENGE_TTL = 300


def _store_challenge(key: str, challenge: bytes):
    """Store a challenge with a five-minute expiry."""

    redis_client.setex(
        key,
        CHALLENGE_TTL,
        json.dumps({
            "challenge": challenge.hex(),
            "nonce": secrets.token_urlsafe(16)
        })
    )


def _consume_challenge(key: str):
    """Atomically retrieve and delete a challenge."""

    script = """
    local value = redis.call('GET', KEYS[1])
    if value then
        redis.call('DEL', KEYS[1])
    end
    return value
    """

    value = redis_client.eval(script, 1, key)

    if not value:
        return None

    return json.loads(value)


# --------------------------------
# REGISTRATION CHALLENGES
# --------------------------------

def store_registration_challenge(user_id: int, challenge: bytes):
    key = f"webauthn:registration:{user_id}"
    _store_challenge(key, challenge)


def get_registration_challenge(user_id: int):
    key = f"webauthn:registration:{user_id}"

    value = redis_client.get(key)

    if not value:
        return None

    return json.loads(value)


def consume_registration_challenge(user_id: int):
    key = f"webauthn:registration:{user_id}"
    return _consume_challenge(key)


# --------------------------------
# AUTHENTICATION CHALLENGES
# --------------------------------

def _authentication_key(
    user_id: int,
    login_challenge_id: str | None = None
):
    """
    Bind authentication challenges to a specific login attempt.

    The optional fallback preserves compatibility with older
    code that stores challenges using only the user ID.
    """

    if login_challenge_id:
        return (
            f"webauthn:authentication:"
            f"{user_id}:{login_challenge_id}"
        )

    return f"webauthn:authentication:{user_id}"


def store_authentication_challenge(
    user_id: int,
    challenge: bytes,
    login_challenge_id: str | None = None
):
    key = _authentication_key(
        user_id,
        login_challenge_id
    )

    _store_challenge(key, challenge)


def consume_authentication_challenge(
    user_id: int,
    login_challenge_id: str | None = None
):
    key = _authentication_key(
        user_id,
        login_challenge_id
    )

    return _consume_challenge(key)
