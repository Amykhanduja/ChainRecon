from typing import List, Dict, Any, Optional
from backend.scanner.models import Finding
from backend.utils.http import safe_request

def check_cors(target_host: str, web_info: Dict[str, Any], asset: Optional[Dict[str, Any]] = None) -> List[Finding]:
    """
    Checks for CORS misconfigurations using OPTIONS requests.
    Supports being called with either:
    1. (target_host, web_info)
    2. (target_host, web_info, asset)
    """
    findings = []

    protocol = web_info.get("protocol", "http")
    base_url = web_info.get("url")
    if not base_url:
        base_url = f"{protocol}://{target_host}/"

    asset_domain = asset.get("domain", target_host.split(":")[0]) if asset else target_host.split(":")[0]

    # Test origins
    test_origins = ["https://chainrecon-test-1.invalid", "https://chainrecon-test-2.invalid"]

    # Track results per origin
    results = {}

    for origin in test_origins:
        headers = {"Origin": origin}
        try:
            response = safe_request(base_url, method="OPTIONS", headers=headers)
            if response and response.get("status_code", 0) == 200:
                results[origin] = response.get("headers", {})
        except Exception:
            continue

    if not results:
        return findings

    # Analyze policies
    # Case 1 & 2: Wildcard
    # Check one representative response for wildcard (headers are lowercase from safe_request)
    first_headers = next(iter(results.values()))
    acao = first_headers.get("access-control-allow-origin", "")
    acac = first_headers.get("access-control-allow-credentials", "").lower() == "true"

    if acao == "*":
        severity = "LOW"
        confidence = "HIGH"
        desc = "CORS policy uses wildcard origin (*)"

        if acac:
            severity = "MEDIUM"
            desc = "CORS policy uses wildcard origin (*) with Access-Control-Allow-Credentials: true"

        findings.append(Finding(
            finding_id="",
            asset=asset_domain,
            url=base_url,
            type="CORS_MISCONFIGURATION",
            severity=severity,
            confidence=confidence,
            title="CORS Misconfiguration",
            description=desc,
            evidence={
                "path": "/",
                "acao_header": acao,
                "acac_header": acac,
                "vulnerability_type": "wildcard_origin"
            },
            recommendation="Specify allowed origins instead of using a wildcard."
        ))

    # Case 3: Reflected Origin
    reflected_origins = []
    for origin, headers in results.items():
        if headers.get("access-control-allow-origin") == origin:
            reflected_origins.append(origin)

    if len(reflected_origins) == len(test_origins):
        # All tested origins reflected
        severity = "LOW"
        if acac:
            severity = "MEDIUM"

        findings.append(Finding(
            finding_id="",
            asset=asset_domain,
            url=base_url,
            type="CORS_MISCONFIGURATION",
            severity=severity,
            confidence="MEDIUM",
            title="CORS Misconfiguration",
            description="CORS policy reflects supplied Origin header",
            evidence={
                "path": "/",
                "reflected_origins": reflected_origins,
                "acac_header": acac,
                "vulnerability_type": "reflected_origin"
            },
            recommendation="Implement a strict whitelist of allowed origins."
        ))

    return findings
