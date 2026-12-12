"""
Context providers for the risk engine.

IP reputation and geolocation are behind small interfaces so a real
service can replace the laboratory fixtures later without touching the
scoring code. Nothing here claims to be threat intelligence: the default
providers read backend/risk_engine/fixtures/lab_network.json, which uses
only RFC 5737 documentation addresses.

Loopback, private and link-local addresses never resolve to a location.
"""

import ipaddress
import json
import logging
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger(__name__)

FIXTURE_FILE = Path(__file__).resolve().parent / "fixtures" / "lab_network.json"


def parse_ip(value: str | None):
    if not value:
        return None
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


@lru_cache(maxsize=1)
def load_fixtures() -> dict:
    with open(FIXTURE_FILE, encoding="utf-8") as fh:
        return json.load(fh)


# --------------------------------------------------
# IP REPUTATION
# --------------------------------------------------

@dataclass
class IPReputation:
    category: str   # threat | suspicious | known_good | unlisted | invalid
    source: str     # which provider answered


class IPReputationProvider:
    """Interface. Return an IPReputation for an address."""

    name = "abstract"

    def lookup(self, ip: str | None) -> IPReputation:  # pragma: no cover
        raise NotImplementedError


class FixtureIPReputationProvider(IPReputationProvider):
    name = "lab_fixture"

    def __init__(self, data: dict | None = None):
        rep = (data or load_fixtures())["ip_reputation"]
        self.lists = {
            category: [ipaddress.ip_network(n) for n in rep.get(category, [])]
            for category in ("threat", "suspicious", "known_good")
        }

    def lookup(self, ip: str | None) -> IPReputation:
        address = parse_ip(ip)
        if address is None:
            return IPReputation("invalid", self.name)
        for category in ("threat", "suspicious", "known_good"):
            if any(address in net for net in self.lists[category]):
                return IPReputation(category, self.name)
        return IPReputation("unlisted", self.name)


# --------------------------------------------------
# GEOLOCATION
# --------------------------------------------------

@dataclass
class GeoLocation:
    country_code: str
    latitude: float
    longitude: float
    label: str
    source: str

    def as_dict(self) -> dict:
        return {
            "country_code": self.country_code,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "label": self.label,
            "source": self.source,
        }


class GeoProvider:
    name = "abstract"

    def locate(self, ip: str | None) -> GeoLocation | None:  # pragma: no cover
        raise NotImplementedError


class FixtureGeoProvider(GeoProvider):
    name = "lab_fixture"

    def __init__(self, data: dict | None = None):
        self.entries = [
            (ipaddress.ip_network(e["network"]), e)
            for e in (data or load_fixtures())["geolocation"]
        ]

    def locate(self, ip: str | None) -> GeoLocation | None:
        address = parse_ip(ip)
        if address is None:
            return None
        for network, e in self.entries:
            if address in network:
                return GeoLocation(e["country_code"], e["latitude"], e["longitude"], e["label"], self.name)
        return None


class IPInfoGeoProvider(GeoProvider):
    """Real lookup for public IPs via ipinfo.io, used only if IPINFO_TOKEN is set."""

    name = "ipinfo"

    def locate(self, ip: str | None) -> GeoLocation | None:
        from backend.risk_engine.geolocation import lookup_ipinfo
        result = lookup_ipinfo(ip)
        if not result:
            return None
        return GeoLocation(result["country_code"], result["latitude"], result["longitude"],
                           result["country_code"], self.name)


class ChainGeoProvider(GeoProvider):
    name = "chain"

    def __init__(self, providers: list[GeoProvider]):
        self.providers = providers

    def locate(self, ip: str | None) -> GeoLocation | None:
        address = parse_ip(ip)
        # Loopback/private/link-local addresses have no geography.
        if address is None or address.is_loopback or address.is_link_local or \
                (address.is_private and not _is_documentation(address)):
            return None
        for provider in self.providers:
            try:
                found = provider.locate(ip)
            except Exception as exc:  # provider failure = unknown, never trusted
                logger.warning("Geo provider %s failed: %s", provider.name, exc)
                found = None
            if found:
                return found
        return None


_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def _is_documentation(address) -> bool:
    return any(address in n for n in _DOC_NETS)


@lru_cache(maxsize=1)
def get_ip_reputation_provider() -> IPReputationProvider:
    return FixtureIPReputationProvider()


@lru_cache(maxsize=1)
def get_geo_provider() -> GeoProvider:
    return ChainGeoProvider([FixtureGeoProvider(), IPInfoGeoProvider()])
