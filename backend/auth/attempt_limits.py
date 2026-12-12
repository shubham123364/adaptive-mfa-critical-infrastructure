"""
Redis-backed attempt counters (shared across Uvicorn workers).

Each counter is a Redis key incremented atomically and given a TTL on its
first increment, so it forms a fixed window. Keys never contain secrets:
only user ids, challenge ids (random, non-secret handles) and IP addresses.
"""

import redis

from backend.config import REDIS_URL

PREFIX = "adaptive_mfa:limit:"

_redis = redis.Redis.from_url(
    REDIS_URL,
    decode_responses=True,
    socket_connect_timeout=3,
    socket_timeout=3,
)

_INCR_WITH_TTL = """
local n = redis.call('INCR', KEYS[1])
if n == 1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return n
"""


def hit(name: str, window_seconds: int) -> int:
    """Record one event and return the count in the current window."""
    return int(_redis.eval(_INCR_WITH_TTL, 1, PREFIX + name, int(window_seconds)))


def count(name: str) -> int:
    value = _redis.get(PREFIX + name)
    return int(value) if value else 0


def reset(name: str) -> None:
    _redis.delete(PREFIX + name)


def seconds_left(name: str) -> int:
    ttl = _redis.ttl(PREFIX + name)
    return max(int(ttl), 0)


def set_flag(name: str, seconds: int, value: str = "1") -> None:
    """Set a key that expires after the given number of seconds (a lock)."""
    _redis.set(PREFIX + name, value, ex=max(int(seconds), 1))
