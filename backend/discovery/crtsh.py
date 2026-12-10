import json
from typing import List, Optional
from backend.config import AppConfig
from backend.logger import get_logger
from backend.utils.http import safe_request

logger = get_logger("discovery.crtsh")

CRTSH_HOST = "crt.sh"


def query_crtsh(root_domain: str, timeout: int = 15, config: Optional[AppConfig] = None) -> List[str]:
    """
    Queries crt.sh JSON endpoint for certificate-associated hostnames.
    Uses safe_request() for scope enforcement, SSRF protection, and TLS verification.

    Args:
        root_domain: The root domain to query for (e.g., "example.com")
        timeout: Request timeout in seconds
        config: Optional AppConfig for scope and security settings

    Returns:
        List of hostnames found in certificate transparency logs
    """
    logger.info(f"Querying crt.sh for {root_domain}...")
    url = f"https://crt.sh/?q=%.{root_domain}&output=json"

    # Configure safe_request for external OSINT source using provider mode
    # crt.sh must be explicitly authorized in AppConfig.authorized_provider_domains
    resp = safe_request(
        url,
        method="GET",
        timeout=timeout,
        max_body_size=10 * 1024 * 1024,  # 10 MiB limit for external sources
        app_config=config,
        is_provider_request=True,
        detailed_error=True,
    )

    if resp is None or resp.get("status_code") != 200:
        error_detail = resp.get("error_detail", "") if resp else ""
        logger.warning(f"crt.sh request failed: {resp.get('error') if resp else 'no_response'} {error_detail}")
        return []

    body = resp.get("body", "")
    if not body:
        return []

    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        logger.warning("crt.sh returned invalid JSON.")
        return []

    hostnames = set()
    for entry in data:
        name_value = entry.get("name_value", "")
        # name_value can contain multiple hostnames separated by newlines
        for name in name_value.splitlines():
            if name.strip():
                hostnames.add(name.strip())

    logger.info(f"crt.sh found {len(hostnames)} results for {root_domain}.")
    return list(hostnames)
