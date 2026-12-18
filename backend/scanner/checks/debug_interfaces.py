import re
from typing import List
from backend.scanner.models import Finding
from backend.utils.http import safe_request
from datetime import datetime, timezone
import logging

logger = logging.getLogger(__name__)

# Common debug interface endpoint paths to probe
DEBUG_INTERFACE_PATHS = [
    # Werkzeug / Flask Debugger
    "/console",
    "/debugger",
    "/debugger/",
    "/__debugger__",
    "/__debugger__/",
    "/_debug",
    "/_debug/",
    # Django Debug
    "/__debug__/",
    "/django/debug/",
    # Spring Boot Actuator
    "/actuator",
    "/actuator/",
    "/actuator/health",
    "/actuator/env",
    "/actuator/info",
    "/actuator/metrics",
    "/actuator/beans",
    "/actuator/mappings",
    "/actuator/configprops",
    "/actuator/heapdump",
    "/actuator/threaddump",
    "/actuator/loggers",
    "/actuator/httptrace",
    "/actuator/scheduledtasks",
    # PHP Debug / Diagnostics
    "/phpinfo.php",
    "/info.php",
    "/test.php",
    "/debug.php",
    "/status.php",
    "/server-status",
    "/server-info",
    # Node.js / Express Debug
    "/__debug",
    "/node-debug",
    "/.well-known/node-debug",
    # Generic debug endpoints
    "/debug",
    "/debug/",
    "/diagnostics",
    "/diagnostics/",
    "/health",
    "/health/",
    "/status",
    "/status/",
    "/metrics",
    "/metrics/",
    "/info",
    "/info/",
    # Java / JMX / JBoss / Tomcat
    "/manager/html",
    "/manager/status",
    "/host-manager/html",
    "/jmx-console",
    "/web-console",
    "/admin-console",
    # .NET / ASP.NET
    "/trace.axd",
    "/elmah.axd",
    "/debug.axd",
    # Generic admin/debug panels
    "/admin/debug",
    "/admin/diagnostic",
    "/admin/status",
    "/panel/debug",
    "/console/debug",
]


# Keywords and patterns that indicate debug/diagnostic interfaces
WERKZEUG_DEBUG_INDICATORS = [
    "werkzeug",
    "flask",
]

DJANGO_DEBUG_INDICATORS = [
    "django",
    "debug",
    "traceback",
    "exception",
    "settings",
    "request information",
    "sql queries",
]

SPRING_ACTUATOR_INDICATORS = [
    "actuator",
    "spring boot",
    "_links",  # Actuator root endpoint has _links
    "spring.application.name",
    "management.endpoints",
]

PHP_DEBUG_INDICATORS = [
    "phpinfo",
    "php version",
    "configuration",
    "php credits",
    "zend engine",
    "loaded modules",
    "environment",
]

NODE_DEBUG_INDICATORS = [
    "node.js",
    "express",
    "v8-inspector",
    "v8 inspector",
    "node-debug",
    "inspector port",
    "inspectorport",
]

GENERIC_DEBUG_INDICATORS = [
    "debug",
    "diagnostic",
    "trace",
    "stack trace",
    "exception",
    "error details",
    "internal error",
    "server info",
    "system information",
    "environment variables",
    "configuration",
]


def _is_werkzeug_debug(content: str, content_type: str) -> bool:
    """Require Werkzeug/Flask branding and debugger-specific UI evidence."""
    if not content or "text/html" not in content_type.lower():
        return False

    content_lower = content.lower()

    has_framework_brand = any(
        re.search(rf"\b{re.escape(indicator)}\b", content_lower)
        for indicator in WERKZEUG_DEBUG_INDICATORS
    )
    if not has_framework_brand:
        return False

    has_debugger_context = bool(
        re.search(
            r"<(?:title|h[1-3])\b[^>]*>\s*(?:werkzeug|flask)\s+debugger\b",
            content_lower,
        )
    )

    has_interactive_console = (
        "interactive console" in content_lower
        or bool(re.search(r'\bid\s*=\s*["\']console["\']', content_lower))
    )

    return has_debugger_context and has_interactive_console

def _is_django_debug(content: str, content_type: str) -> bool:
    """Check if response indicates Django Debug Page."""
    if not content:
        return False
    content_lower = content.lower()
    if "text/html" not in content_type.lower():
        return False
    return any(indicator in content_lower for indicator in DJANGO_DEBUG_INDICATORS)


def _is_spring_actuator(content: str, content_type: str) -> bool:
    """Check if response indicates Spring Boot Actuator."""
    if not content:
        return False
    content_lower = content.lower()
    # Actuator endpoints often return JSON
    if "application/json" in content_type.lower():
        return any(indicator in content_lower for indicator in SPRING_ACTUATOR_INDICATORS)
    # Some actuator endpoints return HTML
    if "text/html" in content_type.lower():
        return any(indicator in content_lower for indicator in SPRING_ACTUATOR_INDICATORS)
    return False


def _is_php_debug(content: str, content_type: str) -> bool:
    """Check if response indicates PHP info/debug page."""
    if not content:
        return False
    content_lower = content.lower()
    if "text/html" not in content_type.lower():
        return False
    return any(indicator in content_lower for indicator in PHP_DEBUG_INDICATORS)


def _is_node_debug(content: str, content_type: str) -> bool:
    """Check if response indicates Node.js debug interface."""
    if not content:
        return False
    content_lower = content.lower()
    if "text/html" not in content_type.lower() and "application/json" not in content_type.lower():
        return False
    return any(indicator in content_lower for indicator in NODE_DEBUG_INDICATORS)



def _is_generic_debug(content: str, content_type: str) -> bool:
    """Check for structured generic debug/diagnostic response evidence."""
    if not content:
        return False

    content_type_lower = content_type.lower()
    if (
        "application/json" not in content_type_lower
        and "text/html" not in content_type_lower
        and "text/plain" not in content_type_lower
    ):
        return False

    # For JSON, inspect structure and values rather than arbitrary message text.
    if "application/json" in content_type_lower:
        import json

        try:
            data = json.loads(content)
        except (ValueError, TypeError):
            return False

        if not isinstance(data, dict):
            return False

        # Explicit debug-mode indicators.
        if data.get("debug_mode") is True or data.get("debug") is True:
            return True

        # Require structured diagnostic information, not keyword mentions.
        has_diagnostics_flag = data.get("diagnostics") is True
        has_system_info = isinstance(data.get("systemInformation"), dict)
        has_environment_info = isinstance(data.get("environmentVariables"), dict)

        return has_diagnostics_flag and (has_system_info or has_environment_info)

    # Non-JSON responses need stronger combinations of indicators.
    content_lower = content.lower()
    strong_indicators = (
        "stack trace",
        "traceback (most recent call last)",
        "environment variables",
        "internal server error",
    )
    return sum(indicator in content_lower for indicator in strong_indicators) >= 2


def _classify_debug_interface(content: str, content_type: str, path: str) -> str:
    """Classify the type of debug interface found."""
    if _is_werkzeug_debug(content, content_type):
        return "werkzeug_debugger"
    if _is_django_debug(content, content_type):
        return "django_debug"
    if _is_spring_actuator(content, content_type):
        return "spring_actuator"
    if _is_php_debug(content, content_type):
        return "php_debug"
    if _is_node_debug(content, content_type):
        return "node_debug"
    if _is_generic_debug(content, content_type):
        return "generic_debug"
    return "unknown"


def _extract_title_snippet(html_content: str) -> str:
    """Extract title tag content from HTML for evidence."""
    import re
    match = re.search(r'<title[^>]*>([^<]+)</title>', html_content, re.IGNORECASE)
    if match:
        return match.group(1).strip()[:100]
    return ""


def _extract_json_keys(content: str, max_keys: int = 10) -> List[str]:
    """Extract top-level JSON keys for evidence (truncated)."""
    import json
    try:
        data = json.loads(content)
        if isinstance(data, dict):
            return list(data.keys())[:max_keys]
    except Exception:
        pass
    return []


def check_debug_interfaces(asset_domain: str, web_info: dict) -> List[Finding]:
    """
    Check for publicly exposed debug and diagnostic interfaces.

    Probes common paths for debug interfaces including:
    - Werkzeug/Flask Debugger
    - Django Debug Pages
    - Spring Boot Actuator
    - PHP info/debug pages
    - Node.js debug endpoints
    - Generic diagnostic endpoints

    Uses safe_request() with GET/HEAD only.
    Requires meaningful debug-specific response evidence (not just HTTP 200).
    Never stores full response bodies or sensitive data in findings.
    """
    findings: List[Finding] = []

    protocol = web_info.get("protocol", "http")
    port = web_info.get("port")
    base_url = web_info.get("url")

    if not base_url or not isinstance(base_url, str):
        return findings


    # Use the scanner's validated AppConfig for request policy.
    app_config = web_info.get("app_config")
    if app_config is None:
        logger.warning("Skipping debug-interface checks: missing AppConfig.")
        return findings

    scope_kwargs = {
        "app_config": app_config,
    }
    cafile = web_info.get("cafile")
    for path in DEBUG_INTERFACE_PATHS:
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
            app_config=app_config,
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
        # We only need first few KB to identify debug interface
        analysis_body = body[:4096] if body else ""

        # Classify the debug interface type
        debug_type = _classify_debug_interface(analysis_body, content_type, path)

        if debug_type == "unknown":
            # Not recognizable as debug interface - skip
            continue

        # Build evidence without storing full response body
        evidence = {
            "debug_interface_type": debug_type,
            "path": path,
            "status_code": status_code,
            "content_type": content_type,
            "detection_method": "GET_content_analysis",
        }

        # Add type-specific evidence (truncated snippets only)
        if debug_type == "werkzeug_debugger":
            evidence["indicators_found"] = [ind for ind in WERKZEUG_DEBUG_INDICATORS if ind in analysis_body.lower()]
            evidence["title_snippet"] = _extract_title_snippet(analysis_body)
        elif debug_type == "django_debug":
            evidence["indicators_found"] = [ind for ind in DJANGO_DEBUG_INDICATORS if ind in analysis_body.lower()]
            evidence["title_snippet"] = _extract_title_snippet(analysis_body)
        elif debug_type == "spring_actuator":
            evidence["indicators_found"] = [ind for ind in SPRING_ACTUATOR_INDICATORS if ind in analysis_body.lower()]
            # Extract JSON keys if it's a JSON response
            if "application/json" in content_type.lower():
                evidence["json_keys"] = _extract_json_keys(analysis_body)
        elif debug_type == "php_debug":
            evidence["indicators_found"] = [ind for ind in PHP_DEBUG_INDICATORS if ind in analysis_body.lower()]
            evidence["title_snippet"] = _extract_title_snippet(analysis_body)
        elif debug_type == "node_debug":
            evidence["indicators_found"] = [ind for ind in NODE_DEBUG_INDICATORS if ind in analysis_body.lower()]
            evidence["title_snippet"] = _extract_title_snippet(analysis_body)
        elif debug_type == "generic_debug":
            evidence["indicators_found"] = [ind for ind in GENERIC_DEBUG_INDICATORS if ind in analysis_body.lower()]
            evidence["title_snippet"] = _extract_title_snippet(analysis_body)

        # Determine severity and confidence based on debug interface type
        if debug_type in ("werkzeug_debugger", "django_debug", "spring_actuator"):
            # Interactive debug consoles / actuator endpoints with sensitive data - HIGH risk
            severity = "HIGH"
            confidence = "HIGH"
        elif debug_type in ("php_debug", "node_debug"):
            # Info disclosure pages - MEDIUM risk
            severity = "MEDIUM"
            confidence = "HIGH"
        else:
            # Generic debug endpoints - LOW/MEDIUM risk
            severity = "MEDIUM"
            confidence = "MEDIUM"

        findings.append(Finding(
            finding_id="",
            asset=asset_domain,
            url=test_url,
            type="DEBUG_INTERFACE_EXPOSURE",
            severity=severity,
            confidence=confidence,
            title=f"Exposed Debug Interface: {debug_type.replace('_', ' ').title()}",
            description=(
                f"Publicly accessible debug/diagnostic interface found at {path}. "
                f"Type: {debug_type.replace('_', ' ')}. "
                f"Exposing debug interfaces can leak sensitive system information, "
                f"stack traces, environment variables, and internal application details "
                f"to unauthorized users. This may enable further attacks."
            ),
            evidence=evidence,
            recommendation=(
                "Disable or restrict access to debug interfaces in production. "
                "For framework debuggers (Werkzeug, Django, Spring Actuator), "
                "ensure DEBUG mode is disabled and actuator endpoints are secured "
                "or disabled. For PHP, remove phpinfo() and similar diagnostic scripts. "
                "Consider IP allowlisting or authentication for any required diagnostic endpoints."
            ),
            detected_at=datetime.now(timezone.utc).isoformat()
        ))

    return findings
