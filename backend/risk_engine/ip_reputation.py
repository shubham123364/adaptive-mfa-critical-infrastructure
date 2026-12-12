
import ipaddress


# Reserved documentation IP ranges used for safe testing.
# These are simulation ranges, not real threat-intelligence indicators.
SUSPICIOUS_IP_RANGES = [
    "198.51.100.0/24",
    "203.0.113.0/24",
]


def get_valid_ip(source_ip: str | None):
    """
    Parse an IP address and reject invalid values.
    """

    if not source_ip:
        return None

    try:
        return ipaddress.ip_address(source_ip.strip())
    except ValueError:
        return None


def is_suspicious_ip(source_ip: str | None) -> bool:
    """
    Check whether an IP belongs to a configured suspicious range.
    """

    address = get_valid_ip(source_ip)

    if address is None:
        return False

    for network in SUSPICIOUS_IP_RANGES:
        if address in ipaddress.ip_network(network):
            return True

    return False


def is_public_ip(source_ip: str | None) -> bool:
    """
    Return True only for globally routable public IP addresses.

    Private, loopback, reserved, link-local and documentation
    addresses are not suitable for public IP geolocation.
    """

    address = get_valid_ip(source_ip)

    if address is None:
        return False

    return address.is_global
