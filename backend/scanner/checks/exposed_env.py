
import re
from typing import List
from datetime import datetime, timezone

from backend.scanner.models import Finding
from backend.utils.http import safe_request

ENV_ASSIGNMENT_PATTERN = re.compile(
    r"^\s*(?:export\s+)?"
    r"(?:DB_[A-Z0-9_]*|APP_[A-Z0-9_]*|"
    r"[A-Z0-9_]*SECRET[A-Z0-9_]*|"
    r"[A-Z0-9_]*PASSWORD[A-Z0-9_]*|"
    r"[A-Z0-9_]*TOKEN[A-Z0-9_]*|"
    r"[A-Z0-9_]*PRIVATE_KEY[A-Z0-9_]*|"
    r"API_KEY|AWS_[A-Z0-9_]+)"
    r"\s*=",
    re.IGNORECASE | re.MULTILINE,
)


def _has_sensitive_env_assignment(body: str) -> bool:
    """Check for recognised sensitive environment-variable assignments."""
    return bool(ENV_ASSIGNMENT_PATTERN.search(body))


def check_exposed_env(asset_domain: str, web_info: dict) -> List[Finding]:
    protocol = web_info.get("protocol", "http")
    url = f"{protocol}://{asset_domain}/.env"

    response = safe_request(url, method="GET")

    if response and response["status_code"] == 200:
        content_type = response["headers"].get("content-type", "")

        if "text/html" not in content_type:
            body = response["body"]

            if _has_sensitive_env_assignment(body):
                return [Finding(
                    finding_id="",
                    asset=asset_domain,
                    url=url,
                    type="EXPOSED_ENV",
                    severity="CRITICAL",
                    confidence="HIGH",
                    title="Exposed Environment Variables",
                    description="An environment configuration file (.env) appears to be publicly accessible.",
                    evidence={
                        "path": "/.env",
                        "status_code": 200,
                        "content_type": content_type,
                    },
                    recommendation="Remove the .env file from the web root or strictly deny access to it.",
                    detected_at=datetime.now(timezone.utc).isoformat()
                )]

    return []
