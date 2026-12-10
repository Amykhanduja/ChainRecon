import socket
import ipaddress
from typing import Optional, List
from backend.config import AppConfig
from backend.logger import get_logger
from backend.utils.http import is_host_in_scope, is_ip_permitted

logger = get_logger("discovery.dns_resolver")

def _select_deterministic_ip(valid_ips: List[str]) -> str:
    """
    Selects a single IP address deterministically from a list of validated IPs.
    Prefers IPv4 over IPv6, then sorts lexicographically for consistency.
    """
    if not valid_ips:
        raise ValueError("No valid IPs to select from")

    # Separate IPv4 and IPv6
    ipv4_ips = []
    ipv6_ips = []
    for ip_str in valid_ips:
        ip_obj = ipaddress.ip_address(ip_str)
        if isinstance(ip_obj, ipaddress.IPv4Address):
            ipv4_ips.append(ip_str)
        else:
            ipv6_ips.append(ip_str)

    # Prefer IPv4, then sort for deterministic selection
    if ipv4_ips:
        return sorted(ipv4_ips)[0]
    return sorted(ipv6_ips)[0]

def resolve_domain(domain: str, config: Optional[AppConfig] = None) -> Optional[str]:
    """
    Resolves a domain name to an IP address using socket.getaddrinfo.
    Resolves ALL IPv4 and IPv6 addresses and validates each against policy.
    Returns a single deterministically selected IP if all resolved IPs are permitted.

    Respects scope configuration if provided.
    """
    # Check scope authorization before resolving
    if config is not None:
        if not config.is_authorized(domain):
            logger.debug(f"Domain {domain} not authorized by scope, skipping resolution")
            return None

    try:
        # Use getaddrinfo to get all addresses (IPv4 and IPv6)
        addr_info = socket.getaddrinfo(
            domain, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
        )

        if not addr_info:
            logger.warning(f"DNS resolution returned no addresses for {domain}")
            return None

        # Extract all unique IPs from resolution results
        resolved_ips: List[str] = []
        for entry in addr_info:
            try:
                sockaddr = entry[4]
                ip_str = sockaddr[0]
                # Skip IPv6 zone IDs
                if "%" in ip_str:
                    logger.debug(f"Skipping scoped address {ip_str} for {domain}")
                    continue
                if ip_str not in resolved_ips:
                    resolved_ips.append(ip_str)
            except (IndexError, TypeError):
                continue

        if not resolved_ips:
            logger.warning(f"Failed to extract any valid IP from DNS response for {domain}")
            return None

        # Validate ALL resolved IPs against policy
        allow_local_lab = config.allow_local_lab if config else False
        local_lab_networks = config.local_lab_allowed_networks if config else None

        valid_ips: List[str] = []
        for ip_str in resolved_ips:
            if not is_ip_permitted(ip_str, allow_local_lab=allow_local_lab, local_lab_networks=local_lab_networks):
                logger.warning(f"Resolved IP {ip_str} for {domain} rejected by destination policy")
                # Fail closed: if ANY resolved IP is blocked, reject the entire domain
                return None
            valid_ips.append(ip_str)

        # All resolved IPs are permitted - select one deterministically
        selected_ip = _select_deterministic_ip(valid_ips)
        logger.info(f"Resolved {domain} to {selected_ip} (from {len(valid_ips)} validated IP(s): {', '.join(valid_ips)})")

        return selected_ip
    except socket.gaierror as e:
        logger.warning(f"Failed to resolve {domain}: {e}")
        return None
    except Exception as e:
        logger.error(f"Unexpected error resolving {domain}: {e}")
        return None
