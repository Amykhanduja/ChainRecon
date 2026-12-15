"""
HTTPS Enforcement Misconfiguration Detection
Stage 2 check for ChainRecon Misconfiguration Scanner.

Detects:
1. HTTP endpoint does not enforce HTTPS where enforcement can reasonably be assessed.
2. HTTP-to-HTTPS redirect behavior (present, missing, or redirecting elsewhere).
3. Unsafe or unexpected redirect destinations.
4. Missing HSTS on HTTPS responses.
5. Weak or invalid HSTS directives, including max-age and includeSubDomains.
6. TLS version and certificate configuration issues using existing Stage 1 TLS enrichment.

Uses safe_request() exclusively. No new dependencies (stdlib only).
"""

import re
from urllib.parse import urlsplit
from typing import List, Dict, Any, Optional
from html.parser import HTMLParser
from datetime import datetime, timezone

from backend.scanner.models import Finding
from backend.utils.http import safe_request, parse_and_validate_url

# ──────────────────────────────────────────────────────────────
# HSTS Header Parsing
# ──────────────────────────────────────────────────────────────

_HSTS_DIRECTIVE_RE = re.compile(
    r'([\w-]+)=(?:"([^"]*)"|([^;,]+))?(?:;|$)',
    re.IGNORECASE,
)

# HSTS header can also be just "max-age=..." without semicolon in some impls
_HSTS_DIRECTIVE_SIMPLE_RE = re.compile(
    r'max-age\s*=\s*(\d+)',
    re.IGNORECASE,
)

# HSTS flag-only directives (no =value): includeSubDomains, preload
_HSTS_FLAG_RE = re.compile(
    r'(?:^|;)\s*(includeSubDomains|preload)\s*(?:;|$)',
    re.IGNORECASE,
)


def _parse_hsts_header(header_value: str) -> dict:
    """
    Parse a Strict-Transport-Security header value into a directives dict.

    Returns dict with keys: 'max-age' (int or None), 'includeSubDomains' (bool),
    'preload' (bool). All directive names are case-insensitive.
    """
    directives = {
        "max_age": None,
        "include_subdomains": False,
        "preload": False,
    }

    if not header_value:
        return directives

    # Parse max-age
    m = _HSTS_DIRECTIVE_SIMPLE_RE.search(header_value)
    if m:
        try:
            directives["max_age"] = int(m.group(1))
        except ValueError:
            pass

    # Parse other directives (includeSubDomains, preload)
    # Handle both "directive" and "directive=1" forms
    for match in _HSTS_DIRECTIVE_RE.finditer(header_value):
        directive_name = match.group(1).lower()
        directive_value = match.group(2) if match.group(2) is not None else match.group(3)

        if directive_name == "includesubdomains":
            # Presence is what matters; value can be "1", "true", or just the name
            directives["include_subdomains"] = True
        elif directive_name == "preload":
            directives["preload"] = True

    # Also check for flag-only directives (no =value): includeSubDomains, preload
    for match in _HSTS_FLAG_RE.finditer(header_value):
        flag = match.group(1).lower()
        if flag == "includesubdomains":
            directives["include_subdomains"] = True
        elif flag == "preload":
            directives["preload"] = True

    return directives


# ──────────────────────────────────────────────────────────────
# Mixed Content Parser (stdlib only - static HTML only)
# ──────────────────────────────────────────────────────────────


class _MixedContentParser:
    """
    Detect HTTP resources loaded in HTTPS HTML response.

    Uses html.parser from stdlib. Only detects resource URLs present in the
    static HTML body (first 10 KiB bounded). Cannot detect JS-injected
    resources, CSS url(), or dynamically loaded content.

    Limitations (per audit):
    - Cannot detect JS-injected resources
    - Cannot detect CSS url() or @import
    - Only sees static HTML body bounded by safe_request (10 KiB)
    """

    RESOURCE_TAGS = {
        "script": "src",
        "link": "href",
        "img": "src",
        "iframe": "src",
        "video": "src",
        "audio": "src",
        "source": "src",
        "embed": "data",
        "object": "data",
    }

    def __init__(self, base_url: str):
        from html.parser import HTMLParser

        super().__init__()
        self.base_url = base_url
        self.mixed_urls: List[str] = []
        self.resource_types: Dict[str, int] = {}

    def feed(self, html: str):
        """Feed HTML text for parsing."""
        self._feed_html(html)
        self.close()

    def _feed_html(self, html: str):
        """Internal feed implementation."""

        class _Parser(HTMLParser):
            def __init__(self, base_url, outer):
                super().__init__()
                self.base_url = base_url
                self.outer = outer

            def handle_starttag(self, tag, attrs):
                tag_lower = tag.lower()
                if tag_lower in self.outer.RESOURCE_TAGS:
                    attr_name = self.outer.RESOURCE_TAGS[tag_lower]
                    attr_dict = dict(attrs)
                    if attr_name in attr_dict:
                        raw_url = attr_dict[attr_name]
                        # Resolve relative URLs against base URL
                        from urllib.parse import urljoin

                        resolved = urljoin(self.base_url, raw_url)
                        # Only flag absolute HTTP URLs (not HTTPS, not protocol-relative)
                        if resolved.startswith("http://"):
                            self.outer.mixed_urls.append(resolved)
                            self.outer.resource_types[tag_lower] = (
                                self.outer.resource_types.get(tag_lower, 0) + 1
                            )

        parser = _Parser(self.base_url, self)
        parser.feed(html)

    def close(self):
        """No-op for compatibility; parsing is done after feed()."""


# ──────────────────────────────────────────────────────────────
# Main Check Function
# ──────────────────────────────────────────────────────────────


def check_https_enforcement(
    domain: str,
    web_info: dict,
    **scope_kwargs,
) -> List[Finding]:
    """
    Entry point for MisconfigurationScanner.

    Executes all HTTPS enforcement detection cases against the target.

    Args:
        domain: Target domain or IP (normalized)
        web_info: Asset web metadata from Stage 1, must include:
            - protocol ("http" or "https")
            - port (int or None)
            - asset_metadata (dict containing full Stage 1 asset with tls_info)
            - url (base URL string)
        **scope_kwargs: Scope authorization parameters passed to safe_request()

    Returns:
        List of Finding objects for all detected misconfigurations.
    """
    findings: List[Finding] = []
    protocol = web_info.get("protocol", "http")
    port = web_info.get("port")

    # Read TLS metadata from Stage 1 asset_metadata (not from web_info directly)
    asset_metadata = web_info.get("asset_metadata", {})
    tls_info = asset_metadata.get("tls_info", {}) if isinstance(asset_metadata, dict) else {}

    host_for_url = f"[{domain}]" if ":" in domain else domain

    # Determine HTTPS URL without assuming HTTP and HTTPS share a port.
    raw_url = web_info.get("url")
    parsed_raw_url = None

    if raw_url and parse_and_validate_url(raw_url):
        try:
            parsed_raw_url = urlsplit(raw_url)
        except ValueError:
            parsed_raw_url = None

    if (
        protocol == "https"
        and parsed_raw_url
        and parsed_raw_url.scheme.lower() == "https"
    ):
        https_url = raw_url
    else:
        https_port = web_info.get("https_port")

        if protocol == "https":
            https_port = port

        if https_port and https_port not in (80, 443):
            https_url = f"https://{host_for_url}:{https_port}/"
        else:
            https_url = f"https://{host_for_url}/"

    # Construct HTTP URL independently.
    http_url = None

    if protocol == "http":
        http_port = web_info.get("port")
    elif protocol == "https":
        http_port = web_info.get("http_port")
    else:
        http_port = None

    if http_port and http_port not in (80, 443):
        http_url = f"http://{host_for_url}:{http_port}/"
    elif http_port == 80:
        http_url = f"http://{host_for_url}/"


    http_url = None
    if protocol == "http":
        http_port = web_info.get("port")
        if http_port and http_port not in (80, 443):
            http_url = f"http://{host_for_url}:{http_port}/"
        elif http_port == 80:
            http_url = f"http://{host_for_url}/"
    elif protocol == "https":
        http_port = web_info.get("http_port")
        if http_port and http_port not in (80, 443):
            http_url = f"http://{host_for_url}:{http_port}/"
        elif http_port == 80:
            http_url = f"http://{host_for_url}/"
    # If http_url is still None, we cannot test HTTP redirect behavior

    # Handle optional cafile for TLS verification in tests
    cafile = scope_kwargs.pop("cafile", None) or web_info.get("cafile") or web_info.get("scope", {}).get("cafile")
    if cafile:
        scope_kwargs["cafile"] = cafile

    # ════════════════════════════════════════════════════════════
    # CASE 1 & 2: HSTS Header Analysis (only on HTTPS)
    # ════════════════════════════════════════════════════════════
    if protocol == "https":
        try:
            resp = safe_request(
                https_url, "HEAD", follow_redirects=False, detailed_error=True, timeout=10, **scope_kwargs
            )

            # Check if the request actually succeeded (has a valid status_code)
            if resp is None or resp.get("status_code") is None:
                # Request failed (network error, TLS error, scope rejection, etc.)
                # Do NOT report HSTS_MISSING - we couldn't reach the HTTPS endpoint
                # But DO report HTTPS_ENDPOINT_UNREACHABLE with error details
                error_category = resp.get("error") if resp else "connection_failed"
                error_detail = resp.get("error_detail") if resp else "HTTPS request failed"
                # Make error description more descriptive for certificate issues
                if "tls" in error_category.lower() or "cert" in error_category.lower() or "ssl" in error_category.lower():
                    description = f"HTTPS endpoint unreachable due to TLS/certificate error: {error_detail}"
                    error_evidence = error_detail  # Include full detail in evidence.error
                else:
                    description = f"HTTPS endpoint could not be reached: {error_category}"
                    error_evidence = error_category
                findings.append(Finding(
                    finding_id="",
                    asset=domain,
                    url=https_url,
                    type="HTTPS_ENDPOINT_UNREACHABLE",
                    severity="HIGH",
                    confidence="HIGH",
                    title="HTTPS Endpoint Unreachable",
                    description=description,
                    evidence={
                        "endpoint": https_url,
                        "error": error_evidence,
                        "error_category": error_category,
                        "error_detail": error_detail,
                    },
                    recommendation="Investigate TLS configuration, certificate validity, and network connectivity.",
                    detected_at=datetime.now(timezone.utc).isoformat()
                ))
            else:
                hsts_header = resp.get("headers", {}).get("strict-transport-security", "")

                if not hsts_header:
                    # HSTS Missing on HTTPS (only when we successfully reached the endpoint)
                    findings.append(Finding(
                        finding_id="",
                        asset=domain,
                        url=https_url,
                        type="HSTS_MISSING",
                        severity="HIGH",
                        confidence="HIGH",
                        title="HSTS Header Missing on HTTPS",
                        description="The HTTPS endpoint does not return a Strict-Transport-Security header.",
                        evidence={"endpoint": https_url},
                        recommendation="Configure the web server to send Strict-Transport-Security header with max-age >= 31536000, includeSubDomains, and preload.",
                        detected_at=datetime.now(timezone.utc).isoformat()
                    ))
                else:
                    directives = _parse_hsts_header(hsts_header)
                    max_age = directives.get("max_age")
                    has_include_subdomains = directives.get("include_subdomains", False)
                    has_preload = directives.get("preload", False)

                    issues: List[str] = []

                    # Check max-age: must be >= 1 year (31536000 seconds) to be compliant
                    if max_age is None:
                        issues.append("missing max-age directive")
                    elif max_age < 31536000:
                        issues.append(f"max-age={max_age} (< 31536000 seconds / 1 year)")

                    # includeSubDomains is required for subdomain coverage
                    if not has_include_subdomains:
                        issues.append("missing includeSubDomains directive")

                    # preload is good practice but we do NOT treat it as a substitute
                    # for a sufficiently long max-age. It's reported as an issue only
                    # when max-age is already adequate.
                    if has_preload and max_age is not None and max_age >= 31536000:
                        # preload is present with good max-age — that's fine, no issue
                        pass
                    elif has_preload and max_age is not None and max_age < 31536000:
                        # preload without adequate max-age is insufficient
                        issues.append("preload directive present but max-age < 1 year")
                    elif has_preload and max_age is None:
                        # preload without max-age
                        issues.append("preload directive present but missing max-age")

                    if issues:
                        findings.append(Finding(
                            finding_id="",
                            asset=domain,
                            url=https_url,
                            type="HSTS_WEAK",
                            severity="MEDIUM",
                            confidence="HIGH",
                            title="HSTS Configuration Weak",
                            description="HSTS header present but configuration does not meet security best practices.",
                            evidence={
                                "hsts_header": hsts_header,
                                "issues": issues,
                                "max_age": max_age,
                            },
                            recommendation="Set max-age >= 31536000 (1 year), add includeSubDomains and preload directives.",
                            detected_at=datetime.now(timezone.utc).isoformat()
                        ))
        except Exception:
            # Any unexpected error - do not report HSTS findings, just skip
            pass

    # ════════════════════════════════════════════════════════════
    # CASE 3: HTTP → HTTPS Redirect Enforcement
    # ════════════════════════════════════════════════════════════
    # Only relevant if HTTPS endpoint is available (from Stage 1 observation)
    https_available = tls_info.get("available") or protocol == "https"

    if https_available and http_url:
        try:
            http_resp = safe_request(
                http_url, "HEAD", follow_redirects=False, detailed_error=True, timeout=10, **scope_kwargs
            )

            if http_resp is None or http_resp.get("status_code") is None:
                # HTTP request failed - cannot assess redirect behavior
                pass
            else:
                status = http_resp.get("status_code", 0)
                location = http_resp.get("headers", {}).get("location", "")

                if status in (301, 302, 303, 307, 308):
                    # Redirect detected
                    if location.startswith("https://"):
                        # Good: redirect to HTTPS
                        # Verify HTTPS actually works
                        try:
                            https_resp = safe_request(
                                location, "HEAD", follow_redirects=False, detailed_error=True, timeout=10, **scope_kwargs
                            )
                            https_status = (
                                https_resp.get("status_code")
                                if isinstance(https_resp, dict)
                                else None
                            )

                            if https_status is None or https_status >= 400:
                                    findings.append(Finding(
                                        finding_id="",
                                        asset=domain,
                                        url=https_url,
                                        type="HTTPS_ENDPOINT_UNREACHABLE",
                                        severity="HIGH",
                                        confidence="MEDIUM",
                                        title="HTTPS Endpoint Unreachable After Redirect",
                                        description="HTTP redirects to HTTPS but HTTPS endpoint returns error.",
                                        evidence={
                                            "http_status": status,
                                            "https_status": https_status,
                                            "redirect_location": location,
                                        },
                                        recommendation="Ensure HTTPS endpoint is accessible and returns 2xx.",
                                        detected_at=datetime.now(timezone.utc).isoformat()
                                    ))
                        except Exception:
                            # HTTPS verification failed - don't report additional findings
                            pass
                    else:
                        # Redirects but not to HTTPS (or relative redirect)
                        if location:
                            # Check if it's a same-host non-HTTPS redirect
                            # or an absolute non-HTTPS URL
                            if location.startswith("http://"):
                                # Redirect to HTTP — unsafe
                                findings.append(Finding(
                                    finding_id="",
                                    asset=domain,
                                    url=http_url,
                                    type="HTTP_REDIRECT_NOT_TO_HTTPS",
                                    severity="MEDIUM",
                                    confidence="HIGH",
                                    title="HTTP Redirects to Non-HTTPS Destination",
                                    description="HTTP endpoint redirects but not to HTTPS.",
                                    evidence={
                                        "http_status": status,
                                        "redirect_location": location,
                                    },
                                    recommendation="Configure HTTP to redirect to HTTPS on the same host.",
                                    detected_at=datetime.now(timezone.utc).isoformat()
                                ))
                            elif location.startswith("https://"):
                                # Redirect to HTTPS — good, but verify
                                pass
                            else:
                                # Relative redirect or other — evaluate
                                # If it's a same-host relative path, check if it resolves to HTTPS
                                findings.append(Finding(
                                    finding_id="",
                                    asset=domain,
                                    url=http_url,
                                    type="HTTP_REDIRECT_NOT_TO_HTTPS",
                                    severity="MEDIUM",
                                    confidence="MEDIUM",
                                    title="HTTP Redirect Destination Unclear",
                                    description=f"HTTP endpoint redirects to unclear destination: {location}",
                                    evidence={
                                        "http_status": status,
                                        "redirect_location": location,
                                    },
                                    recommendation="Configure HTTP to redirect to HTTPS on the same host.",
                                    detected_at=datetime.now(timezone.utc).isoformat()
                                ))
                        else:
                            # No Location header with redirect status — treat as no redirect
                            findings.append(Finding(
                                finding_id="",
                                asset=domain,
                                url=http_url,
                                type="HTTP_NO_REDIRECT_TO_HTTPS",
                                severity="HIGH",
                                confidence="HIGH",
                                title="HTTP Not Redirecting to HTTPS",
                                description="HTTP endpoint does not redirect to HTTPS despite HTTPS being available.",
                                evidence={"http_status": status},
                                recommendation="Configure HTTP to redirect to HTTPS (301/302 to https:// same host).",
                                detected_at=datetime.now(timezone.utc).isoformat()
                            ))

                else:
                    # No redirect at all (status not in 3xx redirect codes)
                    findings.append(Finding(
                        finding_id="",
                        asset=domain,
                        url=http_url,
                        type="HTTP_NO_REDIRECT_TO_HTTPS",
                        severity="HIGH",
                        confidence="HIGH",
                        title="HTTP Not Redirecting to HTTPS",
                        description="HTTP endpoint does not redirect to HTTPS despite HTTPS being available.",
                        evidence={"http_status": status},
                        recommendation="Configure HTTP to redirect to HTTPS (301/302 to https:// same host).",
                        detected_at=datetime.now(timezone.utc).isoformat()
                    ))

        except Exception:
            # Scope rejection or network error — skip
            pass

    # ════════════════════════════════════════════════════════════
    # CASE 4: Mixed Content (only on HTTPS, GET required for body)
    # ════════════════════════════════════════════════════════════
    # Note: Per audit, mixed content is partially feasible — static HTML parsing only.
    # We implement it but document limitations. Skip if we already have findings
    # that would make mixed content analysis less relevant.
    if protocol == "https":
        try:
            resp = safe_request(
                https_url, "GET", follow_redirects=False, detailed_error=True, timeout=10, **scope_kwargs
            )

            if resp is None or resp.get("status_code") is None:
                # Request failed - skip mixed content analysis
                pass
            else:
                content_type = resp.get("headers", {}).get("content-type", "")

                if "text/html" not in content_type:
                    # Not an HTML page — skip mixed content analysis
                    pass
                else:
                    html_body = resp.get("body", "")
                    if not html_body.strip():
                        # Empty body — skip
                        pass
                    else:
                        # Use _MixedContentParser directly (no undefined _InnerParser or InnerRef)
                        mixed_parser = _MixedContentParser(https_url)
                        mixed_parser.feed(html_body)
                        mixed_parser.close()

                        if mixed_parser.mixed_urls:
                            # Classify by resource type
                            active_types = {"script", "iframe", "object", "embed"}
                            has_active = any(
                                t in active_types
                                for t in mixed_parser.resource_types
                            )

                            findings.append(Finding(
                                finding_id="",
                                asset=domain,
                                url=https_url,
                                type="MIXED_CONTENT",
                                severity="HIGH" if has_active else "MEDIUM",
                                confidence="MEDIUM",  # Static analysis only
                                title="Mixed Content Detected",
                                description=(
                                    f"HTTPS page loads {len(mixed_parser.mixed_urls)} "
                                    f"HTTP resources ({', '.join(f'{t}={c}' for t,c in mixed_parser.resource_types.items())})."
                                ),
                                evidence={
                                    "mixed_resource_count": len(mixed_parser.mixed_urls),
                                    "sample_resources": mixed_parser.mixed_urls[:10],
                                    "resource_types": dict(mixed_parser.resource_types),
                                    "has_active_mixed_content": has_active,
                                },
                                recommendation=(
                                    "Migrate all HTTP resources to HTTPS. "
                                    "Use protocol-relative URLs (//) or absolute HTTPS URLs."
                                ),
                                detected_at=datetime.now(timezone.utc).isoformat()
                            ))
        except Exception:
            # Scope rejection or network error — skip
            pass
    # ════════════════════════════════════════════════════════════
    # CASE 5: TLS Version Weaknesses (reads Stage 1 tls_info)
    # ════════════════════════════════════════════════════════════
    # Cipher weakness detection removed until Stage 1 collects cipher info
    if tls_info.get("available"):
        version = tls_info.get("version", "")

        issues: List[str] = []

        # Check for deprecated TLS versions only (from genuine Stage 1 observations)
        if version in ("TLSv1.0", "TLSv1.1", "SSLv2", "SSLv3"):
            issues.append(f"Deprecated protocol version: {version}")

        if issues:
            findings.append(Finding(
                finding_id="",
                asset=domain,
                url=https_url,
                type="WEAK_TLS_CONFIGURATION",
                severity="HIGH",
                confidence="HIGH",
                title="Weak TLS Configuration",
                description=f"TLS endpoint uses deprecated protocol version.",
                evidence={
                    "tls_version": version,
                    "issues": issues,
                },
                recommendation=(
                    "Disable TLS 1.0/1.1. Use TLS 1.2+ with AEAD ciphers "
                    "(AES-GCM, ChaCha20-Poly1305)."
                ),
                detected_at=datetime.now(timezone.utc).isoformat()
            ))

    # ═════════════════════════════════════════════════════════════
    # CASE 6: Certificate Validation Failures (reads Stage 1 tls_info.certificate)
    # ════════════════════════════════════════════════════════════
    cert = tls_info.get("certificate", {})
    if cert:
        issues: List[str] = []

        # 1. Expired certificate - only report if we have a genuine expiry timestamp
        not_after = cert.get("not_after")
        if not_after:
            try:
                # Parse ISO format timestamp, handle both Z suffix and timezone offset
                expiry_str = not_after
                if expiry_str.endswith("Z"):
                    expiry_str = expiry_str[:-1] + "+00:00"
                expiry = datetime.fromisoformat(expiry_str)
                # Ensure expiry is timezone-aware for comparison
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                if expiry < now:
                    issues.append(f"Certificate expired on {not_after}")
            except (ValueError, TypeError):
                # Invalid timestamp format - don't report expiry issue
                pass

        # 2. Self-signed certificate - DO NOT infer from subject==issuer
        # This is unreliable; only report if Stage 1 provides explicit self_signed flag
        # (Currently not provided by Stage 1, so we skip this detection)

        # 3. Hostname mismatch — handled by safe_request() TLS verification
        #    (If mismatch, the scan request itself would fail with SSLError)
        #    We do not generate a separate finding for this, as it would be
        #    captured by the safe_request() failure (no finding returned).

        if issues:
            findings.append(Finding(
                finding_id="",
                asset=domain,
                url=https_url,
                type="CERTIFICATE_VALIDATION_FAILURE",
                severity="HIGH",
                confidence="HIGH",
                title="Certificate Validation Failure",
                description="TLS certificate has validation issues.",
                evidence={
                    "subject": cert.get("subject"),
                    "issuer": cert.get("issuer"),
                    "not_before": cert.get("not_before"),
                    "not_after": cert.get("not_after"),
                    "issues": issues,
                },
                recommendation=(
                    "Replace with valid CA-issued certificate. "
                    "Ensure hostname matches. Monitor expiry."
                ),
                detected_at=datetime.now(timezone.utc).isoformat()
            ))

    # ═════════════════════════════════════════════════════════════
    # Return all findings
    # ═════════════════════════════════════════════════════════════
    return findings
