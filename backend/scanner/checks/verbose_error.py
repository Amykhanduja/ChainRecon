from typing import List
from backend.scanner.models import Finding
from backend.utils.http import safe_request
from datetime import datetime, timezone

INDICATORS = ["traceback", "stack trace", "fatal error", "/var/www/", "/usr/src/"]

def check_verbose_error(asset_domain: str, web_info: dict) -> List[Finding]:
    findings = []
    protocol = web_info.get("protocol", "http")
    # Test a safe URL and a likely non-existent URL to trigger a potential 404/500 error page
    paths = ["/", "/.this_should_404_test"]

    for path in paths:
        url = f"{protocol}://{asset_domain}{path}"
        response = safe_request(url, method="GET")

        if response:
            body_lower = response["body"].lower()
            found_indicator = None

            for ind in INDICATORS:
                if ind in body_lower:
                    found_indicator = ind
                    break

            if found_indicator:
                # To reduce false positives from general text mentioning "error", we require specific technical markers
                findings.append(Finding(
                    finding_id="",
                    asset=asset_domain,
                    url=url,
                    type="VERBOSE_ERROR",
                    severity="LOW",
                    confidence="MEDIUM",
                    title="Verbose Error Message Detected",
                    description="The server returns detailed error messages or stack traces, potentially leaking internal paths or frameworks.",
                    evidence={"path": path, "status_code": response["status_code"], "indicator": found_indicator},
                    recommendation="Configure the application to display generic error messages in production.",
                    detected_at=datetime.now(timezone.utc).isoformat()
                ))
                break # One verbose error finding per asset is enough
    return findings
