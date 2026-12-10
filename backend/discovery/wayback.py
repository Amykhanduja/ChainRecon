import json
from typing import List, Optional
from backend.config import AppConfig
from backend.logger import get_logger
from backend.utils.http import safe_request
from backend.discovery.normalization import normalize_hostname

logger = get_logger("discovery.wayback")

WAYBACK_HOST = "web.archive.org"


def query_wayback(root_domain: str, timeout: int = 20, config: Optional[AppConfig] = None) -> List[str]:
    """
    Queries Wayback Machine CDX API for historical URLs and extracts hostnames.
    Uses safe_request() for scope enforcement, SSRF protection, and TLS verification.

    Args:
        root_domain: The root domain to query for (e.g., "example.com")
        timeout: Request timeout in seconds
        config: Optional AppConfig for scope and security settings

    Returns:
        List of hostnames found in Wayback Machine archives
    """
    logger.info(f"Querying Wayback Machine for {root_domain}...")
    url = f"https://web.archive.org/cdx/search/cdx?url=*.{root_domain}/*&output=json&fl=original&collapse=urlkey"

    # Configure safe_request for external OSINT source using provider mode
    # web.archive.org must be explicitly authorized in AppConfig.authorized_provider_domains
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
        logger.warning(f"Wayback Machine request failed: {resp.get('error') if resp else 'no_response'} {error_detail}")
        return []

    body = resp.get("body", "")
    if not body:
        return []

    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        logger.warning("Wayback Machine returned invalid JSON.")
        return []

    # data is a list of lists: [["original"], ["http://test.example.com/foo"], ...]
    if not data or len(data) < 2:
        return []

    hostnames = set()
    for row in data[1:]:  # Skip header row
        if row and row[0]:
            original_url = row[0]
            # Extract just the hostname part to limit memory usage
            hostname = normalize_hostname(original_url)
            if hostname:
                hostnames.add(hostname)

    logger.info(f"Wayback Machine found {len(hostnames)} unique hostnames for {root_domain}.")
    return list(hostnames)
