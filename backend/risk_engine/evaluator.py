
import time
from datetime import datetime, timedelta, timezone
from math import asin, cos, radians, sin, sqrt

from sqlalchemy.orm import Session

from backend.models import (
    User,
    TrustedDevice,
    LoginAttempt,
)
from backend.risk_engine.scoring import (
    DEVICE_VALUES,
    IP_VALUES,
    LOCATION_VALUES,
    ROLE_VALUES,
    RiskResult,
    combine,
    make_factor,
)
from backend.risk_engine.providers import get_ip_reputation_provider, parse_ip
from backend.auth import attempt_limits
from backend.auth.device_trust import classify_device


from backend.config import PRIVILEGED_ROLES

# Geographic velocity detection thresholds
MIN_TRAVEL_DISTANCE_KM = 500
MAX_TRAVEL_SPEED_KMH = 900


def calculate_distance_km(
    lat1: float,
    lon1: float,
    lat2: float,
    lon2: float,
) -> float:
    """Calculate distance between two coordinates using Haversine."""

    earth_radius_km = 6371.0

    lat1_rad = radians(lat1)
    lat2_rad = radians(lat2)

    delta_lat = radians(lat2 - lat1)
    delta_lon = radians(lon2 - lon1)

    haversine = (
        sin(delta_lat / 2) ** 2
        + cos(lat1_rad)
        * cos(lat2_rad)
        * sin(delta_lon / 2) ** 2
    )

    haversine = min(1.0, max(0.0, haversine))

    central_angle = 2 * asin(sqrt(haversine))

    return earth_radius_km * central_angle


def detect_impossible_travel(
    db: Session,
    user_id: int,
    current_latitude: float | None,
    current_longitude: float | None,
    now: datetime | None = None,
) -> bool:
    """
    Detect a potentially impossible geographic login.

    Compares the current login coordinates with the most
    recent successful login containing geographic coordinates.
    """

    if current_latitude is None or current_longitude is None:
        return False

    if not (-90 <= current_latitude <= 90):
        return False

    if not (-180 <= current_longitude <= 180):
        return False

    current_time = now or datetime.now(timezone.utc)

    previous_login = (
        db.query(LoginAttempt)
        .filter(
            LoginAttempt.user_id == user_id,
            LoginAttempt.success.is_(True),
            LoginAttempt.latitude.isnot(None),
            LoginAttempt.longitude.isnot(None),
        )
        .order_by(LoginAttempt.created_at.desc())
        .first()
    )

    if previous_login is None:
        return False

    previous_time = previous_login.created_at

    if previous_time is None:
        return False

    # Normalize timestamps to UTC.
    if previous_time.tzinfo is None:
        previous_time = previous_time.replace(tzinfo=timezone.utc)

    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)

    elapsed_seconds = (
        current_time - previous_time
    ).total_seconds()

    # Ignore invalid or non-positive time intervals.
    if elapsed_seconds <= 0:
        return False

    distance_km = calculate_distance_km(
        previous_login.latitude,
        previous_login.longitude,
        current_latitude,
        current_longitude,
    )

    if distance_km < MIN_TRAVEL_DISTANCE_KM:
        return False

    elapsed_hours = elapsed_seconds / 3600

    implied_speed_kmh = distance_km / elapsed_hours

    return implied_speed_kmh > MAX_TRAVEL_SPEED_KMH


# --------------------------------------------------
# FACTOR EVALUATORS
# --------------------------------------------------

ROLE_ALIASES = {"employee": "employee", "engineer": "engineer", "operator": "operator"}

# Frequency thresholds (per 15-minute window unless noted).
FAILED_USER_FULL = 5          # failed passwords/codes for this user -> full points
FAILED_IP_FULL = 10           # failed passwords from this IP -> full points
BURST_FREE = 3                # login requests per user per 5 min before it counts
BURST_FULL = 10               # ... and when it reaches full points
FAIL_WINDOW_SECONDS = 15 * 60
BURST_WINDOW_SECONDS = 5 * 60

KNOWN_IP_DAYS = 30
LOCATION_HISTORY_DAYS = 90


def role_factor(user: User):
    role = (user.role or "").strip().lower()
    if role in PRIVILEGED_ROLES:
        status = "privileged"
    else:
        status = ROLE_ALIASES.get(role, "unknown")
    return make_factor(
        "role", status, ROLE_VALUES[status],
        {"privileged": "Privileged account", "unknown": f"Unrecognised role '{role or 'none'}'",
         "operator": "Operator role", "engineer": "Engineer role", "employee": "Standard employee role"}[status],
        {"role": role or None},
    )


def device_factor(db: Session, user: User, device_hash: str | None, now: datetime):
    status, device = classify_device(db, user.id, device_hash, now)
    reasons = {
        "trusted": "Trusted device",
        "trusted_stale": "Trusted device not seen for 30+ days",
        "unknown": "Unknown device",
        "missing": "No device identifier presented (unknown device)",
        "revoked": "Revoked device",
    }
    return make_factor("device", status, DEVICE_VALUES[status], reasons[status],
                       {"device_id": device.id if device else None})


def ip_factor(db: Session, user: User, source_ip: str | None, now: datetime):
    reputation = get_ip_reputation_provider().lookup(source_ip)
    evidence = {"reputation_source": reputation.source, "listed_as": reputation.category}

    if reputation.category in ("threat", "suspicious", "known_good"):
        status = reputation.category
    elif parse_ip(source_ip) is None:
        status = "unknown"
    else:
        seen = db.query(LoginAttempt.id).filter(
            LoginAttempt.user_id == user.id,
            LoginAttempt.source_ip == source_ip,
            LoginAttempt.success.is_(True),
            LoginAttempt.created_at >= now - timedelta(days=KNOWN_IP_DAYS),
        ).first()
        status = "known_for_user" if seen else "unknown"

    reasons = {
        "threat": "IP in configured test-threat range",
        "suspicious": "IP in configured suspicious range",
        "known_good": "IP in organisation network fixture",
        "known_for_user": "IP used by this account recently",
        "unknown": "Unknown IP for this account",
    }
    return make_factor("ip_reputation", status, IP_VALUES[status], reasons[status], evidence)


def location_factor(db: Session, user: User, latitude, longitude, country_code, now: datetime):
    evidence = {"country_code": country_code}

    if latitude is None or longitude is None:
        return make_factor("location", "unknown", LOCATION_VALUES["unknown"],
                           "Location unknown (no geolocation for this address)", evidence)

    if detect_impossible_travel(db, user.id, latitude, longitude, now):
        return make_factor("location", "impossible_travel", LOCATION_VALUES["impossible_travel"],
                           "Impossible travel since the last successful login", evidence)

    history = {
        row[0] for row in db.query(LoginAttempt.country_code).filter(
            LoginAttempt.user_id == user.id,
            LoginAttempt.success.is_(True),
            LoginAttempt.country_code.isnot(None),
            LoginAttempt.created_at >= now - timedelta(days=LOCATION_HISTORY_DAYS),
        ).distinct().all()
    }

    if not history:
        return make_factor("location", "unknown", LOCATION_VALUES["unknown"],
                           "No location history for this account", evidence)
    if country_code in history:
        return make_factor("location", "normal", LOCATION_VALUES["normal"], "Usual location", evidence)
    return make_factor("location", "unusual", LOCATION_VALUES["unusual"],
                       f"Unusual location ({country_code})", {**evidence, "usual": sorted(history)})


def frequency_factor(user: User, source_ip: str | None):
    failed_user = attempt_limits.count(f"login_fail:user:{user.id}") + \
        attempt_limits.count(f"totp_fail:user:{user.id}")
    failed_ip = attempt_limits.count(f"login_fail:ip:{source_ip}") if source_ip else 0
    requests = attempt_limits.count(f"login_req:user:{user.id}")

    parts = {
        "failed_user": min(1.0, failed_user / FAILED_USER_FULL),
        "failed_ip": min(1.0, failed_ip / FAILED_IP_FULL),
        "burst": min(1.0, max(0, requests - BURST_FREE) / (BURST_FULL - BURST_FREE)),
    }
    driver = max(parts, key=parts.get)
    value = parts[driver]
    evidence = {"failed_attempts_user": failed_user, "failed_attempts_ip": failed_ip,
                "login_requests_5min": requests}

    if value == 0:
        return make_factor("frequency", "normal", 0.0, "Normal login frequency", evidence)
    status = "burst" if driver == "burst" else "repeated_failures"
    reason = {
        "failed_user": f"{failed_user} recent failed attempts on this account",
        "failed_ip": f"{failed_ip} recent failed attempts from this IP",
        "burst": f"{requests} login requests in 5 minutes",
    }[driver]
    return make_factor("frequency", status, value, reason, evidence)


def evaluate_login_risk(
    db: Session,
    user: User,
    source_ip: str | None,
    device_identifier_hash: str | None,
    current_latitude: float | None = None,
    current_longitude: float | None = None,
    country_code: str | None = None,
) -> RiskResult:
    """Evaluate all five factors for a login attempt. Never raises for missing context."""

    started = time.perf_counter()
    now = datetime.now(timezone.utc)

    factors = [
        role_factor(user),
        device_factor(db, user, device_identifier_hash, now),
        ip_factor(db, user, source_ip, now),
        location_factor(db, user, current_latitude, current_longitude, country_code, now),
        frequency_factor(user, source_ip),
    ]

    result = combine(factors)
    result.latency_ms = round((time.perf_counter() - started) * 1000, 3)
    return result
