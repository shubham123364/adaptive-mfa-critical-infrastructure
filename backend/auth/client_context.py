"""
Client context helpers.

Forwarded headers (X-Forwarded-For) are not trusted. In LAB_MODE only, the
X-Lab-Client-IP header lets the demonstration simulate a source address
from the fixture networks; it is ignored otherwise.
"""

import ipaddress

from fastapi import Request

from backend import config

LAB_IP_HEADER = "x-lab-client-ip"


def get_client_ip(request: Request) -> str | None:
    if config.LAB_MODE:
        simulated = request.headers.get(LAB_IP_HEADER)
        if simulated:
            try:
                return str(ipaddress.ip_address(simulated.strip()))
            except ValueError:
                pass
    if request.client:
        return request.client.host
    return None


def lab_context_used(request: Request) -> bool:
    return bool(config.LAB_MODE and request.headers.get(LAB_IP_HEADER))
