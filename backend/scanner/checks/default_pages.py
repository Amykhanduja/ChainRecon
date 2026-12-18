"""
Default Pages Detection misconfiguration check for ChainRecon Stage 2.
Implements detection of commonly exposed default or administrative pages.
"""

from typing import List, Dict, Any, Optional
from backend.scanner.models import Finding
from backend.utils.http import safe_request
from datetime import datetime, timezone


# List of common default or administrative paths to probe.
DEFAULT_PATHS = [
    "/admin/",
    "/phpmyadmin/",
    "/setup/",
    "/test/",
    "/login/",
    "/wp-admin/",
    "/server-status",
    "/robots.txt",
    "/.htaccess",
    "/index.html",
    "/index.htm",
    "/default.aspx",
    "/backup/",
    "/backups/",
    "/old/",
    "/archive/",
    "/phpinfo.php",
]


def check_default_pages(target_host: str, web_info: Dict[str, Any], asset: Optional[Dict[str, Any]] = None) -> List[Finding]:
    """
    Checks for exposed default or administrative pages by probing a set of known paths.
    Uses safe_request() exclusively and respects scope, TLS, and response-size limits.

    Args:
        target_host: Normalized host identifier (e.g., domain or IP).
        web_info: Dictionary containing web endpoint metadata (protocol, port, url, etc.).
        asset: Optional full asset dictionary for context (not used directly).

    Returns:
        List of Finding objects for any detected default pages.
    """
    findings = []

    # Determine the base URL for probing
    protocol = web_info.get("protocol", "http")
    base_url = web_info.get("url")
    if not base_url:
        default_port = 443 if protocol == "https" else 80
        host_part = target_host if ":" not in target_host else target_host.split(":")[0]
        base_url = f"{protocol}://{host_part}:{default_port}/"

    # Ensure base_url ends without trailing slash for path concatenation
    if base_url.endswith("/") and not base_url.endswith("//"):
        base_url = base_url.rstrip("/")

    # Extract scope from web_info if present (provided by MisconfigurationScanner run_scan)
    scope = web_info.get("scope")
    scope_kwargs = {}
    if isinstance(scope, dict):
        if "authorized_domains" in scope:
            scope_kwargs["authorized_domains"] = scope["authorized_domains"]
        if "authorized_ips" in scope:
            scope_kwargs["authorized_ips"] = scope["authorized_ips"]
        if "allow_local_lab" in scope:
            scope_kwargs["allow_local_lab"] = scope["allow_local_lab"]
        if "local_lab_hosts" in scope:
            scope_kwargs["local_lab_hosts"] = scope["local_lab_hosts"]
        if "local_lab_networks" in scope:
            scope_kwargs["local_lab_networks"] = scope["local_lab_networks"]

    # Iterate over candidate paths
    for path in DEFAULT_PATHS:
        full_url = f"{base_url}{path}"

        # Perform safe request with scope parameters
        response = safe_request(full_url, method="GET", **scope_kwargs)
        if not response:
            continue

        # Check for 200 OK response
        if response.get("status_code") != 200:
            continue

        # Check body size - treat non-trivial bodies as indicative of real pages
        body = response.get("body", "")
        if len(body) <= 20:  # Threshold to avoid empty/trivial responses
            continue

        # Build evidence - include URL and body size (no full body storage)
        evidence = {
            "probed_path": path,
            "full_url": full_url,
            "status_code": response["status_code"],
            "body_length": len(body),
        }

        # Create finding
        finding = Finding(
            finding_id="",  # Will be assigned by scanner
            asset=asset.get("domain", target_host.split(":")[0]) if asset else target_host.split(":")[0],
            url=full_url,
            type="DEFAULT_PAGE_EXPOSED",
            severity="LOW",
            confidence="MEDIUM",
            title=f"Default page exposed: {path}",
            description=f"The server responded with a 200 OK for {path}, indicating a default or administrative page that may expose sensitive information or default credentials.",
            evidence=evidence,
            recommendation="Review and restrict access to default or administrative pages. Consider removing or securing these endpoints.",
            detected_at=datetime.now(timezone.utc).isoformat(),
        )

        findings.append(finding)

    return findings
