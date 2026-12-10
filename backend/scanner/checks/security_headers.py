from typing import List
from backend.scanner.models import Finding
from backend.utils.http import safe_request
from datetime import datetime, timezone

def check_security_headers(asset_domain: str, web_info: dict) -> List[Finding]:
    protocol = web_info.get("protocol", "http")
    url = f"{protocol}://{asset_domain}/"

    response = safe_request(url, method="HEAD")
    if not response:
        response = safe_request(url, method="GET")

    if not response:
        return []

    headers = response["headers"]
    missing = []

    if "strict-transport-security" not in headers:
        missing.append("Strict-Transport-Security")
    if "content-security-policy" not in headers:
        missing.append("Content-Security-Policy")
    if "x-content-type-options" not in headers:
        missing.append("X-Content-Type-Options")

    if not missing:
        return []

    return [Finding(
        finding_id="",
        asset=asset_domain,
        url=url,
        type="MISSING_SECURITY_HEADER",
        severity="MEDIUM",
        confidence="HIGH",
        title="Missing Security Headers",
        description="The web server is not enforcing basic security headers.",
        evidence={"missing_headers": missing},
        recommendation="Configure the web server to include missing security headers.",
        detected_at=datetime.now(timezone.utc).isoformat()
    )]
