from typing import List
from backend.scanner.models import Finding
from backend.utils.http import safe_request
from datetime import datetime, timezone


# Common API documentation endpoint paths to probe
API_DOCS_PATHS = [
    "/swagger",
    "/swagger/",
    "/swagger-ui",
    "/swagger-ui/",
    "/api-docs",
    "/api-docs/",
    "/openapi.json",
    "/openapi.yaml",
    "/openapi.yml",
    "/redoc",
    "/redoc/",
    "/docs",
    "/docs/",
    "/api/swagger",
    "/api/swagger-ui",
    "/api/docs",
    "/api/redoc",
    "/v1/swagger",
    "/v1/swagger-ui",
    "/v1/docs",
    "/v1/redoc",
    "/swagger.json",
    "/swagger.yaml",
    "/swagger.yml",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api/openapi.json",
    "/api/openapi.yaml",
    "/api/swagger.json",
    "/api/v1/openapi.json",
    "/api/v2/openapi.json",
    "/api/v3/openapi.json",
    "/api/v1/docs",
    "/api/v2/docs",
    "/api/v3/docs",
    "/openapi",
    "/openapi/",
    "/api/schema",
    "/api/schema/",
]


# Keywords and patterns that indicate API documentation
SWAGGER_UI_INDICATORS = [
    "swagger-ui",
    "swaggerui",
    "swagger ui",
    "swagger-ui-bundle",
    "swagger-ui-standalone",
]

REDOC_INDICATORS = [
    "redoc",
    "redocly",
    "redoc-container",
]

OPENAPI_JSON_INDICATORS = [
    '"openapi"',
    '"swagger"',
    '"info"',
    '"paths"',
    '"components"',
]

OPENAPI_YAML_INDICATORS = [
    "openapi:",
    "swagger:",
    "info:",
    "paths:",
    "components:",
]


def _is_swagger_ui(content: str, content_type: str) -> bool:
    """Check if response indicates Swagger UI."""
    if not content:
        return False
    content_lower = content.lower()
    if "text/html" not in content_type.lower():
        return False
    return any(indicator in content_lower for indicator in SWAGGER_UI_INDICATORS)


def _is_redoc(content: str, content_type: str) -> bool:
    """Check if response indicates ReDoc."""
    if not content:
        return False
    content_lower = content.lower()
    if "text/html" not in content_type.lower():
        return False
    return any(indicator in content_lower for indicator in REDOC_INDICATORS)


def _is_openapi_json(content: str, content_type: str) -> bool:
    """Check if response is OpenAPI/Swagger JSON."""
    if not content:
        return False
    ct = content_type.lower()
    if "application/json" not in ct and "text/json" not in ct:
        return False
    content_stripped = content.strip()
    return any(indicator in content_stripped for indicator in OPENAPI_JSON_INDICATORS)


def _is_openapi_yaml(content: str, content_type: str) -> bool:
    """Check if response is OpenAPI/Swagger YAML."""
    if not content:
        return False
    ct = content_type.lower()
    if "application/yaml" not in ct and "application/x-yaml" not in ct and "text/yaml" not in ct:
        return False
    content_stripped = content.strip()
    return any(indicator in content_stripped for indicator in OPENAPI_YAML_INDICATORS)


def _classify_api_docs(content: str, content_type: str, path: str) -> str:
    """Classify the type of API documentation found."""
    if _is_swagger_ui(content, content_type):
        return "swagger_ui"
    if _is_redoc(content, content_type):
        return "redoc"
    if _is_openapi_json(content, content_type):
        return "openapi_json"
    if _is_openapi_yaml(content, content_type):
        return "openapi_yaml"
    # Fallback: path-based heuristic for JSON/YAML endpoints
    if path.endswith(".json") and ("application/json" in content_type.lower() or "text/json" in content_type.lower()):
        return "openapi_json"
    if path.endswith((".yaml", ".yml")) and ("yaml" in content_type.lower()):
        return "openapi_yaml"
    return "unknown"


def check_exposed_api_docs(asset_domain: str, web_info: dict) -> List[Finding]:
    """
    Check for publicly accessible API documentation endpoints.

    Probes common paths for Swagger UI, ReDoc, OpenAPI JSON/YAML.
    Uses safe_request() with GET/HEAD only.
    Requires meaningful documentation-specific response evidence (not just HTTP 200).
    Never stores full response bodies in findings.
    """
    findings: List[Finding] = []

    protocol = web_info.get("protocol", "http")
    port = web_info.get("port")
    base_url = web_info.get("url")

    if not base_url or not isinstance(base_url, str):
        return findings

    # Scope kwargs from web_info
    scope_kwargs = web_info.get("scope", {})
    cafile = web_info.get("cafile")

    for path in API_DOCS_PATHS:
        # Construct full URL
        if base_url.endswith("/"):
            test_url = base_url.rstrip("/") + path
        else:
            test_url = base_url + path

        # Single GET request: response body is required for classification.
        resp = safe_request(
            test_url,
            method="GET",
            follow_redirects=False,
            timeout=10,
            cafile=cafile,
            **scope_kwargs,
        )

        if not resp:
            continue

        status_code = resp.get("status_code")
        if status_code is None or status_code >= 400:
            continue

        headers = resp.get("headers", {})
        content_type = headers.get("content-type", "") or headers.get("Content-Type", "")
        body = resp.get("body", "")

        # Truncate body for analysis (safe_request already limits size)
        # We only need first few KB to identify documentation
        analysis_body = body[:4096] if body else ""

        # Classify the documentation type
        doc_type = _classify_api_docs(analysis_body, content_type, path)

        if doc_type == "unknown":
            # Not recognizable as API documentation - skip
            continue

        # Build evidence without storing full response body
        evidence = {
            "documentation_type": doc_type,
            "path": path,
            "status_code": status_code,
            "content_type": content_type,
            "detection_method": "GET_content_analysis",
        }

        # Add type-specific evidence (truncated snippets only)
        if doc_type == "swagger_ui":
            evidence["indicators_found"] = [ind for ind in SWAGGER_UI_INDICATORS if ind in analysis_body.lower()]
            evidence["title_snippet"] = _extract_title_snippet(analysis_body)
        elif doc_type == "redoc":
            evidence["indicators_found"] = [ind for ind in REDOC_INDICATORS if ind in analysis_body.lower()]
            evidence["title_snippet"] = _extract_title_snippet(analysis_body)
        elif doc_type in ("openapi_json", "openapi_yaml"):
            evidence["indicators_found"] = [ind for ind in (OPENAPI_JSON_INDICATORS if doc_type == "openapi_json" else OPENAPI_YAML_INDICATORS) if ind in analysis_body]
            # Extract OpenAPI version if present
            import re
            version_match = re.search(r'"openapi"\s*:\s*"([^"]+)"', analysis_body) or re.search(r'openapi:\s*"?([^"\s]+)"?', analysis_body)
            if version_match:
                evidence["openapi_version"] = version_match.group(1)

        # Determine severity and confidence based on documentation type
        if doc_type in ("swagger_ui", "redoc"):
            # Interactive UI exposure - higher risk
            severity = "MEDIUM"
            confidence = "HIGH"
        else:
            # Raw OpenAPI spec - lower risk (no interactive UI)
            severity = "LOW"
            confidence = "HIGH"

        findings.append(Finding(
            finding_id="",
            asset=asset_domain,
            url=test_url,
            type="EXPOSED_API_DOCUMENTATION",
            severity=severity,
            confidence=confidence,
            title=f"Exposed API Documentation: {doc_type.replace('_', ' ').title()}",
            description=(
                f"Publicly accessible API documentation found at {path}. "
                f"Type: {doc_type.replace('_', ' ')}. "
                f"Exposing API documentation can leak endpoint structure, parameters, "
                f"and internal API details to unauthorized users."
            ),
            evidence=evidence,
            recommendation=(
                "Restrict access to API documentation endpoints. "
                "Require authentication or limit to internal networks. "
                "If documentation is needed for developers, consider using a separate "
                "authenticated portal or IP allowlist."
            ),
            detected_at=datetime.now(timezone.utc).isoformat()
        ))

    return findings


def _extract_title_snippet(html_content: str) -> str:
    """Extract title tag content from HTML for evidence."""
    import re
    match = re.search(r'<title[^>]*>([^<]+)</title>', html_content, re.IGNORECASE)
    if match:
        return match.group(1).strip()[:100]
    return ""
