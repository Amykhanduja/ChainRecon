from typing import List
from backend.scanner.models import Finding
from backend.utils.http import safe_request
from datetime import datetime, timezone

PATHS = [
    "/",
    "/config/",
    "/docs/",
    "/uploads/",
    "/static/",
    "/backup/",
    "/backups/",
    "/files/",
    "/downloads/",
    "/media/",
    "/images/",
    "/public/",
    "/data/",
    "/logs/",
    "/tmp/",
    "/archive/",
]
def check_directory_listing(asset_domain: str, web_info: dict) -> List[Finding]:
    findings = []
    protocol = web_info.get("protocol", "http")

    for path in PATHS:
        url = f"{protocol}://{asset_domain}{path}"
        response = safe_request(url, method="GET")

        if response and response["status_code"] == 200:
            body_lower = response["body"].lower()
            if "index of" in body_lower and ("<title>index of" in body_lower or "<h1>index of" in body_lower):
                findings.append(Finding(
                    finding_id="",
                    asset=asset_domain,
                    url=url,
                    type="DIRECTORY_LISTING",
                    severity="MEDIUM",
                    confidence="HIGH",
                    title="Directory Listing Enabled",
                    description=f"Directory listing is enabled on path: {path}",
                    evidence={"path": path, "status_code": 200, "directory_listing_detected": True},
                    recommendation="Disable directory indexing in the web server configuration.",
                    detected_at=datetime.now(timezone.utc).isoformat()
                ))
    return findings
