from typing import List
from backend.scanner.models import Finding
from backend.utils.http import safe_request
from datetime import datetime, timezone

def check_exposed_git(asset_domain: str, web_info: dict) -> List[Finding]:
    protocol = web_info.get("protocol", "http")
    url = f"{protocol}://{asset_domain}/.git/HEAD"

    response = safe_request(url, method="GET")

    if response and response["status_code"] == 200:
        if response["body"].startswith("ref:") or "refs/heads/" in response["body"]:
            return [Finding(
                finding_id="",
                asset=asset_domain,
                url=url,
                type="EXPOSED_GIT",
                severity="HIGH",
                confidence="HIGH",
                title="Exposed Git Repository",
                description="A Git repository appears to be publicly accessible.",
                evidence={"path": "/.git/HEAD", "status_code": 200, "response_indicator": "ref:"},
                recommendation="Remove the .git directory from the web root or deny web access to it.",
                detected_at=datetime.now(timezone.utc).isoformat()
            )]
    return []
