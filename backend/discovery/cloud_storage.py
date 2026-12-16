import re
from typing import Dict, Any, Optional
from urllib.parse import urlparse
from backend.config import AppConfig
from backend.discovery.models import Asset
from backend.logger import get_logger
from backend.utils.http import safe_request

logger = get_logger("discovery.cloud_storage")

CLOUD_PROVIDERS = [
    {
        "provider": "AWS S3",
        "domain_regex": r"(?i)(\.s3(-\w+)?\.amazonaws\.com|\.s3-website(-\w+)?\.amazonaws\.com)$",
        "header_key": "server",
        "header_regex": r"(?i)AmazonS3"
    },
    {
        "provider": "Google Cloud Storage",
        "domain_regex": r"(?i)\.storage\.googleapis\.com$",
        "header_key": "server",
        "header_regex": r"(?i)UploadServer"
    },
    {
        "provider": "Azure Blob Storage",
        "domain_regex": r"(?i)\.blob\.core\.windows\.net$",
        "header_key": "server",
        "header_regex": r"(?i)Windows-Azure-Blob"
    }
]

def _identify_provider_by_domain(domain: str) -> Optional[str]:
    for cp in CLOUD_PROVIDERS:
        if re.search(cp["domain_regex"], domain):
            return cp["provider"]
    return None

def _identify_provider_by_headers(headers: Dict[str, str]) -> Optional[str]:
    # Normalizing to lower case
    lower_headers = {k.lower(): v for k, v in headers.items()}
    for cp in CLOUD_PROVIDERS:
        key = cp["header_key"]
        if key in lower_headers and re.search(cp["header_regex"], lower_headers[key]):
            return cp["provider"]
    return None

def check_cloud_storage(asset: Asset, timeout: int = 5, config: Optional[AppConfig] = None) -> None:
    """
    Checks if a discovered asset is a cloud storage endpoint and attempts
    a safe metadata request to determine public exposure.

    Args:
        asset: Asset to check for cloud storage exposure
        timeout: Request timeout in seconds
        config: Optional AppConfig for scope and security settings
    """
    provider = _identify_provider_by_domain(asset.domain)

    # If not identified by domain, try identifying by existing HTTP probe headers if web is available
    if not provider and asset.web and asset.web.get("available"):
        # Synthesize a headers dictionary from the stored 'server' info
        # (Assuming http_probe.py populated 'server' in web dict)
        server_val = asset.web.get("server")
        if server_val:
            provider = _identify_provider_by_headers({"server": server_val})

    if not provider:
        return

    logger.info(f"Potential {provider} endpoint identified: {asset.domain}")

    endpoint_url = asset.web.get("url") if (asset.web and asset.web.get("url")) else f"https://{asset.domain}"

    # Authorization mode depends on the endpoint host:
    # - Endpoint on a real provider domain (e.g. *.s3.amazonaws.com): the
    #   endpoint is a third-party service, so it must be explicitly authorized
    #   via AppConfig.authorized_provider_domains and requested with
    #   is_provider_request=True. This never widens target scope; if no
    #   provider domains are configured, safe_request rejects the request.
    # - Custom/CNAME endpoint (e.g. assets.example.com fronting a bucket) or
    #   local-lab endpoint: the host belongs to the assessed target, so it
    #   stays under normal target-scope authorization.
    endpoint_host = (urlparse(endpoint_url).hostname or "").lower()
    use_provider_mode = (
        bool(config is not None and config.authorized_provider_domains)
        and _identify_provider_by_domain(endpoint_host) is not None
    )

    # Use safe_request for HEAD request with scope enforcement and anti-SSRF
    resp = safe_request(
        endpoint_url,
        method="HEAD",
        timeout=timeout,
        app_config=config,
        is_provider_request=use_provider_mode,
        detailed_error=True,
    )

    publicly_accessible = False
    evidence = "Unknown"
    status_code = None
    headers_found = {}

    if resp is not None and resp.get("status_code") is not None:
        status_code = resp["status_code"]
        headers_found = {k.lower(): v for k, v in resp.get("headers", {}).items()}

        if status_code in (200, 201, 202, 203, 204):
            evidence = f"HTTP {status_code} OK (Public access permitted)"
            publicly_accessible = True
        elif status_code in (401, 403):
            evidence = f"HTTP {status_code} (Access Denied/Private)"
            publicly_accessible = False
        elif status_code == 404:
            evidence = f"HTTP 404 (Bucket/Endpoint not found or hidden)"
            publicly_accessible = False
        else:
            evidence = f"HTTP {status_code} (Unexpected response)"
    elif resp is not None:
        # Request was rejected by safe_request (scope, blocked, etc.)
        error_category = resp.get("error", "rejected")
        error_detail = resp.get("error_detail", "")
        evidence = f"Request {error_category}: {error_detail}"
        publicly_accessible = False
    else:
        evidence = "Connection failed or no response"

    # If the domain check didn't definitively identify the provider but we got a response,
    # let's confirm the provider via the headers just to be sure
    confirmed_provider = _identify_provider_by_headers(headers_found) or provider

    asset.cloud_storage = {
        "detected": True,
        "provider": confirmed_provider,
        "endpoint": endpoint_url,
        "status_code": status_code,
        "publicly_accessible": publicly_accessible,
        "evidence": evidence
    }
