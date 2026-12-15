from typing import List, Dict, Any, Tuple
from backend.scanner.models import Finding
from backend.utils.http import safe_request
from datetime import datetime, timezone


def _parse_set_cookie_header(cookie_header: str) -> Tuple[str, Dict[str, str]]:
    """
    Parse a Set-Cookie header value into cookie name and attributes.

    Returns (cookie_name, attributes_dict) where attributes_dict contains
    all cookie attributes with their values (or empty string for flags).
    """
    parts = cookie_header.split(";")
    if not parts:
        return "", {}

    # First part is name=value
    name_value = parts[0].strip()
    if "=" not in name_value:
        return "", {}

    cookie_name = name_value.split("=")[0].strip()

    attributes = {}
    for part in parts[1:]:
        part = part.strip()
        if "=" in part:
            key, value = part.split("=", 1)
            attributes[key.strip().lower()] = value.strip()
        else:
            # Flag attribute (e.g., Secure, HttpOnly)
            attributes[part.lower()] = ""

    return cookie_name, attributes


def _evaluate_cookie_security(cookie_name: str, attributes: Dict[str, str], scheme: str) -> Dict[str, Any]:
    """
    Evaluate cookie security attributes against best practices.

    Returns a dict with:
    - missing: list of missing security attributes
    - present: list of present security attributes
    - issues: list of security issues found
    - is_session_like: boolean indicating if this appears to be a session/auth cookie
    """
    missing = []
    present = []
    issues = []

    # Check Secure flag
    if "secure" in attributes:
        present.append("Secure")
    else:
        missing.append("Secure")
        if scheme == "https":
            issues.append("Missing Secure flag on HTTPS origin")
        else:
            # On HTTP: we observed cookie delivered over insecure transport
            issues.append("Cookie delivered over insecure HTTP transport (missing Secure flag)")

    # Check HttpOnly flag
    if "httponly" in attributes:
        present.append("HttpOnly")
    else:
        missing.append("HttpOnly")
        issues.append("Missing HttpOnly flag (accessible to JavaScript)")

    # Check SameSite attribute
    samesite = attributes.get("samesite", "").lower()
    if samesite in ("strict", "lax", "none"):
        present.append(f"SameSite={samesite.capitalize()}")
        if samesite == "none":
            if "secure" not in attributes:
                issues.append("SameSite=None requires Secure flag")
    else:
        missing.append("SameSite")
        issues.append("Missing SameSite attribute (CSRF risk)")

    # Check __Host- prefix
    if cookie_name.startswith("__Host-"):
        present.append("__Host- prefix")
        # __Host- requires Secure, Path=/, no Domain
        if "secure" not in attributes:
            issues.append("__Host- prefix requires Secure flag")
        if attributes.get("path", "") != "/":
            issues.append("__Host- prefix requires Path=/")
        if "domain" in attributes:
            issues.append("__Host- prefix must not have Domain attribute")
    elif cookie_name.startswith("__Secure-"):
        present.append("__Secure- prefix")
        if "secure" not in attributes:
            issues.append("__Secure- prefix requires Secure flag")

    # Check Domain attribute - do not assume broad scope based on leading dot
    # (modern browsers treat leading dot same as no dot; both are host-only for same-site)
    # We note the domain is set but don't flag as inherently insecure
    domain = attributes.get("domain", "")
    if domain:
        present.append(f"Domain={domain}")

    # Check Path attribute
    path = attributes.get("path", "")
    if path and path != "/":
        present.append(f"Path={path}")

    # Check Expires/Max-Age (session vs persistent)
    has_expiry = "expires" in attributes or "max-age" in attributes

    # Determine if session-like cookie - CONSERVATIVE/UNCERTAIN classification
    # We cannot definitively know cookie purpose from name alone
    # Return "unknown" instead of boolean to avoid overclaiming
    # NOTE: csrf/xsrf are explicitly EXCLUDED as they are anti-CSRF tokens, not session identifiers
    # "token" alone is too generic - only match specific token patterns
    session_indicators = [
        "session", "sess", "sid", "auth", "jwt",
        "remember", "identity", "user", "login", "account",
        "access_token", "refresh_token", "id_token", "bearer"
    ]
    cookie_lower = cookie_name.lower()
    has_session_indicators = any(indicator in cookie_lower for indicator in session_indicators)

    # Conservative: we don't know the true purpose, so classify as uncertain
    # Possible values: "likely_session", "unlikely_session", "unknown"
    if has_session_indicators:
        session_classification = "likely_session"
    elif cookie_lower.startswith("__host-") or cookie_lower.startswith("__secure-"):
        # Prefixed cookies are typically auth/session
        session_classification = "likely_session"
    else:
        session_classification = "unknown"

    return {
        "missing": missing,
        "present": present,
        "issues": issues,
        "session_classification": session_classification,
        "has_session_indicators": has_session_indicators,
        "has_expiry": has_expiry,
        "scheme": scheme,
    }


def _determine_severity_confidence(eval_result: Dict[str, Any]) -> Tuple[str, str]:
    """
    Determine severity and confidence based on evaluation results.

    Context-sensitive:
    - Likely-session cookies missing Secure on HTTPS = HIGH (we verified HTTPS)
    - Likely-session cookies missing HttpOnly/SameSite = MEDIUM
    - Non-session/unknown cookies with issues = LOW/MEDIUM
    - Cookie delivered over insecure HTTP transport = MEDIUM for likely_session, LOW for others
    """
    issues = eval_result["issues"]
    session_classification = eval_result.get("session_classification", "unknown")
    scheme = eval_result["scheme"]

    if not issues:
        return "INFO", "HIGH"

    is_likely_session = session_classification == "likely_session"

    # On HTTPS: Secure flag matters - we verified the connection is HTTPS
    if scheme == "https":
        if is_likely_session and "Missing Secure flag on HTTPS origin" in issues:
            return "HIGH", "HIGH"
        if is_likely_session and "Missing HttpOnly flag (accessible to JavaScript)" in issues:
            return "MEDIUM", "MEDIUM"
        if is_likely_session and "Missing SameSite attribute (CSRF risk)" in issues:
            return "MEDIUM", "HIGH"
        if "Missing Secure flag on HTTPS origin" in issues:
            return "MEDIUM", "MEDIUM"
        if "Missing HttpOnly flag (accessible to JavaScript)" in issues:
            return "MEDIUM", "MEDIUM"
        if "Missing SameSite attribute (CSRF risk)" in issues:
            return "LOW", "MEDIUM"
        return "LOW", "MEDIUM"

    # On HTTP: Cookie delivered over insecure transport is an observed finding
    # (not "expected" - we verified the connection IS HTTP and cookie lacks Secure)
    if is_likely_session:
        if "Cookie delivered over insecure HTTP transport (missing Secure flag)" in issues:
            return "MEDIUM", "HIGH"
        if "Missing HttpOnly flag (accessible to JavaScript)" in issues:
            return "MEDIUM", "MEDIUM"
        if "Missing SameSite attribute (CSRF risk)" in issues:
            return "MEDIUM", "HIGH"
        return "LOW", "MEDIUM"

    # Unknown/non-session on HTTP
    if "Cookie delivered over insecure HTTP transport (missing Secure flag)" in issues:
        return "LOW", "HIGH"
    if "Missing HttpOnly flag (accessible to JavaScript)" in issues:
        return "LOW", "MEDIUM"
    if "Missing SameSite attribute (CSRF risk)" in issues:
        return "LOW", "MEDIUM"
    return "LOW", "MEDIUM"


def _build_evidence(cookie_name: str, eval_result: Dict[str, Any]) -> Dict[str, Any]:
    """Build sanitized evidence dict - NEVER includes cookie values."""
    return {
        "cookie_name": cookie_name,
        "scheme": eval_result["scheme"],
        "attributes_present": eval_result["present"],
        "attributes_missing": eval_result["missing"],
        "issues": eval_result["issues"],
        "session_classification": eval_result.get("session_classification", "unknown"),
        "has_session_indicators": eval_result.get("has_session_indicators", False),
        "has_expiry": eval_result["has_expiry"],
    }


def check_cookie_attributes(asset_domain: str, web_info: dict) -> List[Finding]:
    """
    Check cookie security attributes on the target's root endpoint.

    Uses GET request to retrieve Set-Cookie headers, evaluates each cookie
    for security attribute compliance, and generates findings with
    sanitized evidence (cookie names and attributes only - NEVER values).
    """
    findings = []
    protocol = web_info.get("protocol", "http")
    url = f"{protocol}://{asset_domain}/"

    response = safe_request(url, method="GET")

    if not response:
        return []

    # Get multi_headers which preserves multiple Set-Cookie values as a list
    multi_headers = response.get("multi_headers", {})
    set_cookie_values = multi_headers.get("set-cookie", [])

    if not set_cookie_values:
        return []

    for cookie_header in set_cookie_values:
        if not isinstance(cookie_header, str) or not cookie_header.strip():
            continue

        cookie_name, attributes = _parse_set_cookie_header(cookie_header)

        if not cookie_name:
            continue

        eval_result = _evaluate_cookie_security(cookie_name, attributes, protocol)

        if not eval_result["issues"]:
            # No issues found - skip generating finding for secure cookies
            continue

        severity, confidence = _determine_severity_confidence(eval_result)
        evidence = _build_evidence(cookie_name, eval_result)

        # Build description - WITHOUT cookie name (privacy)
        issues_str = "; ".join(eval_result["issues"])
        session_class = eval_result.get("session_classification", "unknown")
        if session_class == "likely_session":
            cookie_type = "likely session/auth"
        else:
            cookie_type = "non-session"
        description = f"{cookie_type.capitalize()} cookie has security issues: {issues_str}"

        # Build recommendation
        missing_attrs = eval_result["missing"]
        if missing_attrs:
            recommendation = f"Add missing cookie attributes: {', '.join(missing_attrs)}"
        else:
            recommendation = "Review cookie configuration for security best practices"

        # Add specific recommendations for prefix violations
        for issue in eval_result["issues"]:
            if "__Host-" in issue or "__Secure-" in issue:
                recommendation += f"; {issue}"

        findings.append(Finding(
            finding_id="",
            asset=asset_domain,
            url=url,
            type="INSECURE_COOKIE_ATTRIBUTES",
            severity=severity,
            confidence=confidence,
            title="Insecure Cookie Attributes",
            description=description,
            evidence=evidence,
            recommendation=recommendation,
            detected_at=datetime.now(timezone.utc).isoformat()
        ))

    return findings