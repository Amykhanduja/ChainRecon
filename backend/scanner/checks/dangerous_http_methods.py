from typing import List
from backend.scanner.models import Finding
from backend.utils.http import safe_request
from datetime import datetime, timezone


DANGEROUS_METHODS = {"TRACE", "PUT", "DELETE", "PATCH"}


def check_dangerous_http_methods(asset_domain: str, web_info: dict) -> List[Finding]:
    """
    Check for dangerous HTTP methods advertised in the Allow header.

    Uses safe_request() with OPTIONS only and inspects the Allow response header.
    Detects advertised TRACE, PUT, DELETE, PATCH methods.
    Never sends these methods directly.
    Treats advertised methods as potential exposure, not confirmed vulnerability.
    Handles missing Allow headers, unsupported OPTIONS, and request errors safely.
    """
    findings: List[Finding] = []

    protocol = web_info.get("protocol", "http")
    port = web_info.get("port")
    base_url = web_info.get("url")

    if not base_url or not isinstance(base_url, str):
        # Cannot construct URL without base_url
        return findings

    # Scope kwargs from web_info
    scope_kwargs = web_info.get("scope", {})
    cafile = web_info.get("cafile")

    # Send OPTIONS request to inspect Allow header
    resp = safe_request(
        base_url,
        method="OPTIONS",
        follow_redirects=False,
        timeout=10,
        cafile=cafile,
        **scope_kwargs,
    )

    if not resp:
        # Request failed (network error, scope rejection, etc.)
        return findings

    status_code = resp.get("status_code")
    if status_code is None:
        return findings

    # If OPTIONS returns an error status (405, 500, 501, etc.), the server
    # doesn't properly support OPTIONS - no findings
    if status_code >= 400:
        return findings

    headers = resp.get("headers", {})
    allow_header = headers.get("allow") or headers.get("Allow")

    if not allow_header:
        # No Allow header - no advertised methods to evaluate
        return findings

    # Parse the Allow header (comma-separated methods)
    advertised_methods = {m.strip().upper() for m in allow_header.split(",") if m.strip()}

    # Find intersection with dangerous methods
    found_dangerous = sorted(DANGEROUS_METHODS & advertised_methods)

    if not found_dangerous:
        return findings

    # Build finding for each dangerous method found
    for method in found_dangerous:
        findings.append(Finding(
            finding_id="",
            asset=asset_domain,
            url=base_url,
            type="DANGEROUS_HTTP_METHOD_ADVERTISED",
            severity="MEDIUM",
            confidence="LOW",  # Advertised only, not confirmed exploitable
            title=f"Dangerous HTTP Method Advertised: {method}",
            description=(
                f"The server advertises the '{method}' HTTP method in the Allow header. "
                f"This method is considered potentially dangerous if exposed without proper "
                f"access controls. This is a potential exposure finding - the method is "
                f"advertised but has not been confirmed as exploitable."
            ),
            evidence={
                "advertised_method": method,
                "allow_header": allow_header,
                "all_advertised_methods": sorted(advertised_methods),
                "detection_method": "OPTIONS_Allow_header",
            },
            recommendation=(
                f"Review whether the '{method}' method is intentionally exposed. "
                f"If not required, disable it in the web server configuration. "
                f"If required, ensure proper authentication, authorization, and CSRF protections."
            ),
            detected_at=datetime.now(timezone.utc).isoformat()
        ))

    return findings