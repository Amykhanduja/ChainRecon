import socket
from typing import Optional
from backend.logger import get_logger

logger = get_logger("discovery.dns_resolver")

def resolve_domain(domain: str) -> Optional[str]:
    """
    Resolves a domain name to an IP address using basic socket resolution.
    """
    try:
        ip_address = socket.gethostbyname(domain)
        logger.info(f"Resolved {domain} to {ip_address}")
        return ip_address
    except socket.gaierror as e:
        logger.warning(f"Failed to resolve {domain}: {e}")
        return None
    except Exception as e:
        logger.error(f"Unexpected error resolving {domain}: {e}")
        return None
