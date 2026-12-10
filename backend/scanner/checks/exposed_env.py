from typing import List
from backend.scanner.models import Finding
from backend.utils.http import safe_request
from datetime import datetime, timezone

def check_exposed_env(asset_domain: str, web_info: dict) -> List[Finding]:
    protocol = web_info.get("protocol", "http")
    url = f"{protocol}://{asset_domain}/.env"

    response = safe_request(url, method="GET")

    if response and response["status_code"] == 200:
        content_type = response["headers"].get("content-type", "")
        # Very basic heuristic: .env is usually text/plain or octet-stream, rarely html
        if "text/html" not in content_type:
            body = response["body"]
            # Look for typical .env structure safely without logging the values
            if "=" in body and ("DB_" in body or "APP_" in body or "SECRET" in body):
                return [Finding(
                    finding_id="",
                    asset=asset_domain,
                    url=url,
                    type="EXPOSED_ENV",
                    severity="CRITICAL",
                    confidence="HIGH",
                    title="Exposed Environment Variables",
                    description="An environment configuration file (.env) appears to be publicly accessible.",
                    evidence={"path": "/.env", "status_code": 200, "content_type": content_type},
                    recommendation="Remove the .env file from the web root or strictly deny access to it.",
                    detected_at=datetime.now(timezone.utc).isoformat()
                )]
    return []
