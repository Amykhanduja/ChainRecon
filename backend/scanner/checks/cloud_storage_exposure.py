import logging
from urllib.parse import urlparse

from backend.config import AppConfig
from backend.discovery.cloud_storage import _identify_provider_by_domain
from backend.scanner.models import Finding
from backend.utils.http import safe_request

logger = logging.getLogger("scanner.checks.cloud_storage_exposure")


def _select_provider_mode(endpoint_url, app_config) -> bool:
    """
    Returns True only when HEAD revalidation of endpoint_url must use
    provider request mode: the endpoint host is classified as a cloud
    provider host by Stage 1's anchored domain matching AND the threaded
    validated AppConfig explicitly authorizes provider domains.

    Fail-closed: any missing/invalid hostname, missing AppConfig, or empty
    authorized_provider_domains yields False, so the check stays in normal
    target-scope mode (or safe_request rejects) and never widens scope.
    """
    if not isinstance(endpoint_url, str) or not endpoint_url.strip():
        return False
    if not isinstance(app_config, AppConfig):
        return False
    try:
        app_config.validate()
    except (ValueError, TypeError, AttributeError):
        return False
    if not app_config.authorized_provider_domains:
        return False
    endpoint_host = (urlparse(endpoint_url).hostname or "").lower()
    if not endpoint_host:
        return False
    return _identify_provider_by_domain(endpoint_host) is not None


def check_cloud_storage_exposure(domain: str, web_info: dict, asset: dict) -> list:
    """
    Revalidates cloud storage exposure at scan time using HEAD-only requests.
    Never enumerates or lists bucket/container contents.
    """
    findings = []
    cloud_storage = asset.get("cloud_storage", {})
    if not cloud_storage.get("detected"):
        return findings

    endpoint_url = cloud_storage.get("endpoint")
    provider = cloud_storage.get("provider")
    if not endpoint_url or not provider:
        return findings

    # Extract scope from web_info
    scope = web_info.get("scope", {})
    eff_domains = scope.get("authorized_domains")
    eff_ips = scope.get("authorized_ips")
    eff_lab = scope.get("allow_local_lab")
    eff_lab_hosts = scope.get("local_lab_hosts")
    eff_lab_nets = scope.get("local_lab_networks")

    # Validated AppConfig threaded by MisconfigurationScanner.run_scan()
    # (check_web_info["app_config"]); may be absent for direct invocations,
    # in which case provider mode is never selected (fail-closed).
    app_config = web_info.get("app_config")

    # Provider mode mirrors Stage 1 discovery exactly: anchored provider-host
    # classification of the endpoint host, gated on this AppConfig's
    # authorized_provider_domains. Substring matching is never used.
    use_provider_mode = _select_provider_mode(endpoint_url, app_config)

    # Single HEAD request to revalidate reachability and collect headers.
    # HEAD-only: never issue GET to a bucket root (that enumerates objects).
    try:
        if use_provider_mode:
            # Provider mode authorizes against authorized_provider_domains
            # only; passing target-scope kwargs here would narrow (and
            # reject) the third-party provider host, so they are omitted.
            resp = safe_request(
                endpoint_url,
                method="HEAD",
                timeout=5,
                app_config=app_config,
                is_provider_request=True,
                detailed_error=True,
            )
        else:
            # Normal mode: custom/CNAME or local-lab endpoint under target
            # scope. No app_config is passed, preserving the existing
            # scoped_request_policy/explicit-scope behavior.
            resp = safe_request(
                endpoint_url,
                method="HEAD",
                timeout=5,
                is_provider_request=False,
                authorized_domains=eff_domains,
                authorized_ips=eff_ips,
                allow_local_lab=eff_lab,
                local_lab_hosts=eff_lab_hosts,
                local_lab_networks=eff_lab_nets,
                detailed_error=True
            )
    except Exception as e:
        logger.debug(f"HEAD check failed for {endpoint_url}: {e}")
        return []

    if not resp or resp.get("status_code") != 200:
        return []

    headers = {k.lower(): v for k, v in resp.get("headers", {}).items()}

    # Evidence-based confirmation without listing contents
    is_public = False
    signature_found = "N/A"

    # Azure: check for public access header in HEAD response
    if provider == "Azure Blob Storage" and "x-ms-blob-public-access" in headers:
        is_public = True
        signature_found = f"Header x-ms-blob-public-access: {headers['x-ms-blob-public-access']}"

    # S3/GCS: HEAD alone cannot reliably confirm public listing without enumeration.
    # Per security policy, we do NOT issue GET to bucket roots as that performs ListObjects.
    # If HEAD 200 is the only evidence, we treat it as inconclusive and return no finding.

    if is_public:
        findings.append(
            Finding(
                finding_id="",
                asset=domain,
                url=endpoint_url,
                type="CLOUD_STORAGE_EXPOSURE",
                severity="HIGH",
                confidence="HIGH",
                title=f"Publicly Accessible {provider} Bucket/Container",
                description=f"Publicly accessible cloud storage container identified at {endpoint_url}. Confirmed via provider-specific evidence at scan time.",
                evidence={"provider": provider, "endpoint": endpoint_url, "signature": signature_found},
                recommendation=f"Restrict access to the {provider} bucket/container. Ensure public access is disabled in provider settings (e.g., Block Public Access for S3, IAM policies for GCS/Azure)."
            )
        )

    return findings