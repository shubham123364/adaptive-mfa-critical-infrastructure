
import logging
import os
import ipaddress
from pathlib import Path

import httpx
from dotenv import load_dotenv

from backend.risk_engine.ip_reputation import is_public_ip


# Locate the project root regardless of the current working directory.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(dotenv_path=PROJECT_ROOT / ".env")

logger = logging.getLogger(__name__)

IPINFO_API_URL = "https://ipinfo.io/{ip}/json"
IPINFO_TOKEN = os.getenv("IPINFO_TOKEN")
REQUEST_TIMEOUT = 5.0


def get_ip_geolocation(source_ip: str | None) -> dict | None:
    """
    Resolve approximate location for an IP through the provider chain
    (laboratory fixtures first, then ipinfo.io if IPINFO_TOKEN is set).

    Returns country_code, latitude, longitude, label and source, or None
    when the address has no meaningful location (loopback, private) or
    no provider knows it. None is scored as "unknown", never as trusted.
    """

    from backend.risk_engine.providers import get_geo_provider

    location = get_geo_provider().locate(source_ip)
    return location.as_dict() if location else None


def lookup_ipinfo(source_ip: str | None) -> dict | None:
    """
    Resolve approximate geographic information for a public IP via ipinfo.io.

    Returns country_code, latitude and longitude, or None
    when the lookup cannot be completed safely.
    """

    if not source_ip:
        return None

    try:
        address = ipaddress.ip_address(source_ip.strip())
    except ValueError:
        return None

    if not is_public_ip(str(address)):
        return None

    if not IPINFO_TOKEN:
        return None

    url = IPINFO_API_URL.format(ip=str(address))

    try:
        response = httpx.get(
            url,
            params={"token": IPINFO_TOKEN},
            timeout=REQUEST_TIMEOUT,
            follow_redirects=False,
        )

        response.raise_for_status()
        data = response.json()

        country_code = data.get("country")
        location = data.get("loc")

        if not isinstance(country_code, str):
            return None

        country_code = country_code.strip().upper()

        if len(country_code) != 2 or not country_code.isalpha():
            return None

        if not isinstance(location, str):
            return None

        latitude_text, longitude_text = location.split(",", maxsplit=1)

        latitude = float(latitude_text)
        longitude = float(longitude_text)

        if not (-90 <= latitude <= 90):
            return None

        if not (-180 <= longitude <= 180):
            return None

        return {
            "country_code": country_code,
            "latitude": latitude,
            "longitude": longitude,
        }

    except (
        httpx.HTTPError,
        ValueError,
        TypeError,
        KeyError,
    ) as exc:
        logger.warning("IP geolocation lookup failed: %s", exc)
        return None
