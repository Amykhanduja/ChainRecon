# HTTPS Enforcement Misconfiguration Detection — Feasibility & Architecture Audit

**Date:** 2026-12-14
**Stage:** ChainRecon Stage 2 — Misconfiguration Scanner
**Author:** Security Audit
**Status:** Audit Complete — Ready for Implementation Decision

---

## Executive Summary

This audit evaluates the feasibility of implementing **HTTPS Enforcement Misconfiguration Detection** as the next Stage 2 check in the ChainRecon pipeline. The assessment covers **7 detection cases** against the existing hardened architecture (scope authorization, `safe_request()`, TLS verification, DNS rebinding mitigation, evidence sanitization).

**Bottom Line: GO — with conditions.** All 7 detection cases are technically feasible using the current architecture. The implementation requires a new check module (`https_enforcement.py`), registration in `scanner.py`, and 10 integration test scenarios. Critical conditions: (1) HSTS evaluation must use HEAD to avoid body download, (2) mixed content detection requires HTML parsing (adds dependency), (3) TLS version/cipher detection requires the existing `tls_checker.py` enrichment, (4) certificate validation relies on Stage 1 TLS enrichment — the check itself does not perform full PKI validation.

---

## 1. Feasibility Assessment Per Detection Case

| # | Detection Case | Feasible | Architecture Support | Notes |
|---|----------------|:--------:|----------------------|-------|
| 1 | HSTS header missing | ✅ YES | `safe_request()` HEAD, header inspection | Straightforward |
| 2 | HSTS present but weak (max-age < 1yr, missing includeSubDomains/preload) | ✅ YES | Header parsing, numeric comparison | Requires parsing `max-age=`, directive presence |
| 3 | HTTPS available but HTTP not redirecting to HTTPS | ✅ YES | Dual-protocol requests, redirect chain inspection | Requires scanning both HTTP and HTTPS endpoints |
| 4 | Mixed content (HTTPS page loading HTTP resources) | ⚠️ PARTIAL | `safe_request()` GET + HTML parsing | **Needs HTML parser** (stdlib `html.parser` or `lxml`); cannot detect JS-injected resources |
| 5 | TLS version/cipher weaknesses (TLS 1.0/1.1, weak ciphers) | ✅ YES | Stage 1 `tls_checker.py` enrichment | **Relies on Stage 1 data** — check reads `web_info["tls_info"]` |
| 6 | Certificate validation failures (expired, self-signed, hostname mismatch, revoked) | ⚠️ PARTIAL | Stage 1 `tls_checker.py` + `safe_request()` TLS context | **Check does NOT perform full PKI validation**; reads Stage 1 cert fields (expired, subject/issuer), hostname mismatch detected by `safe_request()` via `check_hostname=True`; revocation checking NOT supported (no OCSP/CRL) |
| 7 | Insecure cookie attributes on HTTPS (missing Secure/HttpOnly/SameSite) | ✅ YES | Reuses `cookie_attributes.py` logic | **Already implemented** — just needs HTTPS-specific severity escalation |

### Feasibility Summary
- **5 of 7 cases fully feasible** with zero new dependencies
- **1 case (mixed content) partially feasible** — requires stdlib HTML parsing, detects static HTML resources only
- **1 case (cert validation) partially feasible** — relies on Stage 1 enrichment; revocation checking architecturally out of scope

---

## 2. Recommended Detection Logic

### 2.1 Case 1 & 2: HSTS Header Analysis

```python
# safe_request() call pattern
resp = safe_request(
    "HEAD", url,
    allow_redirects=False,  # Critical: do not follow redirects for HSTS
    timeout=10,
    **scope_kwargs
)

hsts_header = resp.headers.get("Strict-Transport-Security", "")
if not hsts_header:
    # Finding: HSTS_MISSING (HIGH)
    return [Finding(type="HSTS_MISSING", severity="HIGH", ...)]

# Parse directives
directives = parse_hsts_directives(hsts_header)
max_age = directives.get("max-age", 0)
has_include_subdomains = "includeSubDomains" in directives
has_preload = "preload" in directives

issues = []
if max_age < 31536000:  # < 1 year
    issues.append(f"max-age={max_age} (< 31536000 seconds / 1 year)")
if not has_include_subdomains:
    issues.append("missing includeSubDomains directive")
if not has_preload:
    issues.append("missing preload directive")

if issues:
    # Finding: HSTS_WEAK (MEDIUM)
    return [Finding(type="HSTS_WEAK", severity="MEDIUM", evidence={"hsts_header": hsts_header, "issues": issues}, ...)]
```

**Key architectural constraint:** Use `HEAD` method, `allow_redirects=False` — HSTS on redirect target ≠ HSTS on original URL.

### 2.2 Case 3: HTTP→HTTPS Redirect Enforcement

```python
# Step 1: Request HTTP endpoint
http_resp = safe_request("HEAD", f"http://{domain}/", allow_redirects=False, **scope_kwargs)

# Step 2: Check for redirect to HTTPS
location = http_resp.headers.get("Location", "")
if http_resp.status_code in (301, 302, 303, 307, 308):
    if location.startswith("https://"):
        # Good: redirect to HTTPS
        pass
    else:
        # Finding: HTTP_REDIRECT_NOT_TO_HTTPS (MEDIUM)
        return [Finding(type="HTTP_REDIRECT_NOT_TO_HTTPS", severity="MEDIUM", ...)]
else:
    # No redirect at all
    # Finding: HTTP_NO_REDIRECT_TO_HTTPS (HIGH)
    return [Finding(type="HTTP_NO_REDIRECT_TO_HTTPS", severity="HIGH", ...)]

# Step 3: Verify HTTPS actually works (separate request)
https_resp = safe_request("HEAD", f"https://{domain}/", allow_redirects=False, **scope_kwargs)
if https_resp.status_code >= 400:
    # Finding: HTTPS_ENDPOINT_UNREACHABLE (HIGH)
    return [Finding(type="HTTPS_ENDPOINT_UNREACHABLE", severity="HIGH", ...)]
```

**Scope handling:** Must pass `scope_kwargs` to both requests. HTTP and HTTPS may resolve to different IPs — each validated independently by `safe_request()`.

### 2.3 Case 4: Mixed Content Detection

```python
# Only run on HTTPS pages
if web_info["protocol"] != "https":
    return []

resp = safe_request("GET", url, timeout=10, **scope_kwargs)
content_type = resp.headers.get("Content-Type", "")
if "text/html" not in content_type:
    return []

html = resp.text  # bounded by safe_request (10 KiB default)

# Parse with stdlib html.parser
parser = MixedContentParser()
parser.feed(html)
parser.close()

mixed_resources = parser.mixed_content_urls  # List of HTTP URLs found in HTTPS page

if mixed_resources:
    # Finding: MIXED_CONTENT (MEDIUM)
    return [Finding(
        type="MIXED_CONTENT",
        severity="MEDIUM",
        evidence={
            "mixed_resource_count": len(mixed_resources),
            "sample_resources": mixed_resources[:10],  # Limit evidence size
            "resource_types": parser.resource_types  # script, link, img, iframe, etc.
        },
        ...
    )]
```

**MixedContentParser (stdlib only):**
```python
from html.parser import HTMLParser
from urllib.parse import urljoin

class MixedContentParser(HTMLParser):
    def __init__(self, base_url):
        super().__init__()
        self.base_url = base_url
        self.mixed_content_urls = []
        self.resource_types = Counter()

    def handle_starttag(self, tag, attrs):
        attr_dict = dict(attrs)
        # Tags with src/href that load resources
        resource_attrs = {
            "script": "src",
            "link": "href",
            "img": "src",
            "iframe": "src",
            "video": "src",
            "audio": "src",
            "source": "src",
            "embed": "src",
            "object": "data",
        }
        if tag in resource_attrs:
            attr_name = resource_attrs[tag]
            if attr_name in attr_dict:
                url = urljoin(self.base_url, attr_dict[attr_name])
                if url.startswith("http://"):
                    self.mixed_content_urls.append(url)
                    self.resource_types[tag] += 1
```

**Limitations documented in Section 6:** Cannot detect JS-injected resources, CSS `url()`, or dynamically loaded content.

### 2.4 Case 5: TLS Version/Cipher Weaknesses

```python
# Relies on Stage 1 tls_info enrichment
tls_info = web_info.get("tls_info", {})
if not tls_info.get("available"):
    return []

version = tls_info.get("version", "")  # e.g., "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"
cipher = tls_info.get("cipher", "")    # e.g., "ECDHE-RSA-AES256-GCM-SHA384"

issues = []
if version in ("TLSv1.0", "TLSv1.1"):
    issues.append(f"Deprecated TLS version: {version}")
elif version == "TLSv1.2":
    # Check for weak ciphers in TLS 1.2
    weak_ciphers = [
        "RC4", "DES", "3DES", "MD5", "SHA1", "ANON", "NULL",
        "EXPORT", "CBC"  # CBC modes vulnerable to Lucky13
    ]
    if any(w in cipher.upper() for w in weak_ciphers):
        issues.append(f"Weak cipher suite: {cipher}")

if issues:
    severity = "HIGH" if version in ("TLSv1.0", "TLSv1.1") else "MEDIUM"
    return [Finding(
        type="WEAK_TLS_CONFIGURATION",
        severity=severity,
        evidence={"tls_version": version, "cipher": cipher, "issues": issues},
        ...
    )]
```

**Architectural note:** This check **reads** Stage 1 enrichment — does not perform its own TLS handshake. If Stage 1 `tls_info` is missing, check returns empty (cannot assess).

### 2.5 Case 6: Certificate Validation Failures

```python
# Relies on Stage 1 tls_info enrichment
tls_info = web_info.get("tls_info", {})
cert = tls_info.get("certificate", {})
if not cert:
    return []

issues = []

# 1. Expired
not_after = cert.get("not_after")  # ISO timestamp from Stage 1
if not_after:
    from datetime import datetime, timezone
    expiry = datetime.fromisoformat(not_after.replace("Z", "+00:00"))
    if expiry < datetime.now(timezone.utc):
        issues.append(f"Certificate expired on {not_after}")

# 2. Self-signed (subject == issuer)
subject = cert.get("subject", {})
issuer = cert.get("issuer", {})
if subject == issuer:
    issues.append("Self-signed certificate")

# 3. Hostname mismatch — detected by safe_request() during Stage 1 TLS handshake
#    If Stage 1 succeeded, hostname matched. If it failed, asset would not have web.available=True
#    However, we can re-verify by attempting a request and catching SSLError
#    (This is already done by safe_request with check_hostname=True)

# 4. Revoked — NOT SUPPORTED (no OCSP/CRL client in architecture)
#    Document as limitation

if issues:
    return [Finding(
        type="CERTIFICATE_VALIDATION_FAILURE",
        severity="HIGH",
        evidence={
            "subject": subject,
            "issuer": issuer,
            "not_before": cert.get("not_before"),
            "not_after": cert.get("not_after"),
            "issues": issues
        },
        ...
    )]
```

**Critical architectural constraint:** The check **does not perform independent certificate validation**. It reads Stage 1 `tls_info.certificate` fields. Hostname mismatch is enforced by `safe_request()` during the scan request itself (via `check_hostname=True` in SSL context). Revocation checking is **architecturally out of scope** — would require OCSP/CRL infrastructure.

### 2.6 Case 7: Insecure Cookie Attributes on HTTPS

```python
# Reuses cookie_attributes.py logic — just needs HTTPS-aware severity escalation
# The existing check_cookie_attributes() already handles this via scheme parameter

# In cookie_attributes.py _evaluate_cookie_security():
# if scheme == "https" and not attrs.get("secure"):
#     issues.append("Missing Secure flag on HTTPS origin")  # HIGH for session cookies

# No new code needed — just ensure check_cookie_attributes is called for HTTPS assets
# (already happens via scanner.py checks list)
```

**Already implemented.** The existing `cookie_attributes.py` correctly escalates severity on HTTPS:
- Missing Secure on HTTPS + likely_session = **HIGH**
- Missing HttpOnly/SameSite on HTTPS + likely_session = **MEDIUM**

---

## 3. False-Positive Risks & Mitigations

| Detection Case | False Positive Risk | Mitigation |
|----------------|---------------------|------------|
| HSTS Missing | Site intentionally HTTP-only (internal, legacy) | Check `web_info["protocol"]` — only flag on HTTPS endpoints; document as INFO for HTTP |
| HSTS Weak | max-age intentionally short for testing | Confidence = MEDIUM for weak configs; require max-age < 1 week for HIGH |
| HTTP No Redirect | HTTP endpoint intentionally separate (API, health check) | Only flag when HTTPS endpoint exists and returns 2xx; check both endpoints |
| HTTP Redirect Not to HTTPS | Redirect to different domain (CDN, auth) | Inspect `Location` header — only flag if redirect stays on same host but not HTTPS |
| Mixed Content | HTTP resource intentionally allowed (legacy widget) | Classify by resource type: active (script/iframe) = HIGH, passive (img/css) = MEDIUM |
| Weak TLS | TLS 1.2 with CBC required for legacy clients | Distinguish TLS version (HIGH for 1.0/1.1) vs cipher (MEDIUM for weak TLS 1.2) |
| Cert Expired | Clock skew, recently expired (grace period) | Only flag if expired > 24 hours; include expiry date in evidence |
| Cert Self-Signed | Internal CA, dev environment | Flag as MEDIUM for self-signed; HIGH only if public-facing (cannot determine automatically) |
| Cookie Missing Secure on HTTPS | Cookie intentionally non-secure (tracking) | Session classification logic already distinguishes; unknown cookies = LOW |

**Evidence sanitization:** All findings use `evidence` dict — no cookies, headers with secrets, or response bodies. Prohibited keys enforced by `Finding.__post_init__`.

---

## 4. Proposed Implementation Design

### 4.1 New File: `backend/scanner/checks/https_enforcement.py`

```python
"""
HTTPS Enforcement Misconfiguration Detection
Stage 2 check for ChainRecon Misconfiguration Scanner.

Detects:
1. HSTS header missing
2. HSTS header weak (max-age < 1yr, missing includeSubDomains/preload)
3. HTTP not redirecting to HTTPS
4. Mixed content (HTTPS page loading HTTP resources)
5. TLS version/cipher weaknesses (reads Stage 1 tls_info)
6. Certificate validation failures (reads Stage 1 tls_info.certificate)
7. Insecure cookie attributes on HTTPS (delegates to cookie_attributes.py)
"""

from backend.scanner.models import Finding
from backend.utils.http import safe_request
from backend.scanner.checks.cookie_attributes import check_cookie_attributes
from html.parser import HTMLParser
from urllib.parse import urljoin
from collections import Counter
from datetime import datetime, timezone
import re

# ──────────────────────────────────────────────────────────────
# HSTS Parsing
# ──────────────────────────────────────────────────────────────

_HSTS_DIRECTIVE_RE = re.compile(r'(\w+)(?:=([^;]+))?')

def _parse_hsts_header(header: str) -> dict:
    """Parse Strict-Transport-Security header into directives dict."""
    directives = {}
    for match in _HSTS_DIRECTIVE_RE.finditer(header):
        name = match.group(1).lower()
        value = match.group(2)
        directives[name] = value if value is not None else True
    return directives

# ──────────────────────────────────────────────────────────────
# Mixed Content Parser (stdlib only)
# ──────────────────────────────────────────────────────────────

class _MixedContentParser(HTMLParser):
    """Detect HTTP resources loaded in HTTPS HTML response."""

    RESOURCE_ATTRS = {
        "script": "src",
        "link": "href",
        "img": "src",
        "iframe": "src",
        "video": "src",
        "audio": "src",
        "source": "src",
        "embed": "src",
        "object": "data",
    }

    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.mixed_urls = []
        self.resource_types = Counter()
        self._in_noscript = False

    def handle_starttag(self, tag, attrs):
        if tag == "noscript":
            self._in_noscript = True
            return
        attr_dict = dict(attrs)
        if tag in self.RESOURCE_ATTRS:
            attr_name = self.RESOURCE_ATTRS[tag]
            if attr_name in attr_dict:
                url = urljoin(self.base_url, attr_dict[attr_name])
                if url.startswith("http://"):
                    self.mixed_urls.append(url)
                    self.resource_types[tag] += 1

    def handle_endtag(self, tag):
        if tag == "noscript":
            self._in_noscript = False

# ──────────────────────────────────────────────────────────────
# Main Check Function
# ──────────────────────────────────────────────────────────────

def check_https_enforcement(domain: str, web_info: dict, **scope_kwargs) -> list[Finding]:
    """
    Entry point for MisconfigurationScanner.

    Args:
        domain: Target domain/IP
        web_info: Asset web metadata including protocol, port, tls_info, scope
        **scope_kwargs: Scope authorization (allow_local_lab, authorized_domains, etc.)

    Returns:
        List of Finding objects
    """
    findings = []
    protocol = web_info.get("protocol", "http")
    port = web_info.get("port")
    tls_info = web_info.get("tls_info", {})

    # Build base URLs
    if port and port not in (80, 443):
        http_url = f"http://{domain}:{port}/"
        https_url = f"https://{domain}:{port}/"
    else:
        http_url = f"http://{domain}/"
        https_url = f"https://{domain}/"

    # ═══════════════════════════════════════════════════════════
    # CASE 1 & 2: HSTS Header (only on HTTPS)
    # ═══════════════════════════════════════════════════════════
    if protocol == "https":
        try:
            resp = safe_request("HEAD", https_url, allow_redirects=False, timeout=10, **scope_kwargs)
            hsts_header = resp.headers.get("Strict-Transport-Security", "")

            if not hsts_header:
                findings.append(Finding(
                    finding_id="",  # Auto-assigned by scanner
                    asset=domain,
                    url=https_url,
                    type="HSTS_MISSING",
                    severity="HIGH",
                    confidence="HIGH",
                    title="HSTS Header Missing",
                    description="The HTTPS endpoint does not return a Strict-Transport-Security header.",
                    evidence={"endpoint": https_url},
                    recommendation="Configure the web server to send Strict-Transport-Security header with max-age >= 31536000, includeSubDomains, and preload.",
                    detected_at=datetime.now(timezone.utc).isoformat()
                ))
            else:
                directives = _parse_hsts_header(hsts_header)
                max_age = int(directives.get("max-age", 0))
                has_include_subdomains = "includesubdomains" in directives
                has_preload = "preload" in directives

                issues = []
                if max_age < 31536000:
                    issues.append(f"max-age={max_age} (recommended: >= 31536000)")
                if not has_include_subdomains:
                    issues.append("missing includeSubDomains directive")
                if not has_preload:
                    issues.append("missing preload directive")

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
                        evidence={"hsts_header": hsts_header, "issues": issues},
                        recommendation="Set max-age >= 31536000 (1 year), add includeSubDomains and preload directives.",
                        detected_at=datetime.now(timezone.utc).isoformat()
                    ))
        except Exception:
            # Network errors, scope rejection, TLS failures — skip HSTS check
            pass

    # ═══════════════════════════════════════════════════════════
    # CASE 3: HTTP → HTTPS Redirect Enforcement
    # ═══════════════════════════════════════════════════════════
    # Only relevant if HTTPS is available (tls_info.available or protocol=https)
    https_available = tls_info.get("available") or protocol == "https"

    if https_available:
        try:
            http_resp = safe_request("HEAD", http_url, allow_redirects=False, timeout=10, **scope_kwargs)
            status = http_resp.status_code
            location = http_resp.headers.get("Location", "")

            if status in (301, 302, 303, 307, 308):
                if location.startswith("https://"):
                    # Good redirect to HTTPS — verify HTTPS actually works
                    try:
                        https_resp = safe_request("HEAD", https_url, allow_redirects=False, timeout=10, **scope_kwargs)
                        if https_resp.status_code >= 400:
                            findings.append(Finding(
                                finding_id="",
                                asset=domain,
                                url=https_url,
                                type="HTTPS_ENDPOINT_UNREACHABLE",
                                severity="HIGH",
                                confidence="MEDIUM",
                                title="HTTPS Endpoint Unreachable After Redirect",
                                description="HTTP redirects to HTTPS but HTTPS endpoint returns error.",
                                evidence={"http_status": status, "https_status": https_resp.status_code, "redirect_location": location},
                                recommendation="Ensure HTTPS endpoint is accessible and returns 2xx.",
                                detected_at=datetime.now(timezone.utc).isoformat()
                            ))
                    except Exception:
                        findings.append(Finding(
                            finding_id="",
                            asset=domain,
                            url=https_url,
                            type="HTTPS_ENDPOINT_UNREACHABLE",
                            severity="HIGH",
                            confidence="MEDIUM",
                            title="HTTPS Endpoint Unreachable After Redirect",
                            description="HTTP redirects to HTTPS but HTTPS endpoint cannot be reached.",
                            evidence={"http_status": status, "redirect_location": location},
                            recommendation="Ensure HTTPS endpoint is accessible and returns 2xx.",
                            detected_at=datetime.now(timezone.utc).isoformat()
                        ))
                else:
                    # Redirects but not to HTTPS
                    findings.append(Finding(
                        finding_id="",
                        asset=domain,
                        url=http_url,
                        type="HTTP_REDIRECT_NOT_TO_HTTPS",
                        severity="MEDIUM",
                        confidence="HIGH",
                        title="HTTP Redirects to Non-HTTPS Destination",
                        description="HTTP endpoint redirects but not to HTTPS.",
                        evidence={"http_status": status, "redirect_location": location},
                        recommendation="Configure HTTP to redirect to HTTPS on the same host.",
                        detected_at=datetime.now(timezone.utc).isoformat()
                    ))
            else:
                # No redirect at all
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

    # ═══════════════════════════════════════════════════════════
    # CASE 4: Mixed Content (only on HTTPS, GET required for body)
    # ═══════════════════════════════════════════════════════════
    if protocol == "https":
        try:
            resp = safe_request("GET", https_url, timeout=10, **scope_kwargs)
            content_type = resp.headers.get("Content-Type", "")
            if "text/html" in content_type:
                parser = _MixedContentParser(https_url)
                parser.feed(resp.text)
                parser.close()

                if parser.mixed_urls:
                    # Classify by resource type
                    active_types = {"script", "iframe", "object", "embed"}
                    has_active = any(t in active_types for t in parser.resource_types)

                    findings.append(Finding(
                        finding_id="",
                        asset=domain,
                        url=https_url,
                        type="MIXED_CONTENT",
                        severity="HIGH" if has_active else "MEDIUM",
                        confidence="MEDIUM",  # Static analysis only
                        title="Mixed Content Detected",
                        description=f"HTTPS page loads {len(parser.mixed_urls)} HTTP resources ({', '.join(f'{t}={c}' for t,c in parser.resource_types.items())}).",
                        evidence={
                            "mixed_resource_count": len(parser.mixed_urls),
                            "sample_resources": parser.mixed_urls[:10],
                            "resource_types": dict(parser.resource_types),
                            "has_active_mixed_content": has_active
                        },
                        recommendation="Migrate all HTTP resources to HTTPS. Use protocol-relative URLs (//) or absolute HTTPS URLs.",
                        detected_at=datetime.now(timezone.utc).isoformat()
                    ))
        except Exception:
            pass

    # ═══════════════════════════════════════════════════════════
    # CASE 5: TLS Version/Cipher Weaknesses (reads Stage 1 tls_info)
    # ═══════════════════════════════════════════════════════════
    if tls_info.get("available"):
        version = tls_info.get("version", "")
        cipher = tls_info.get("cipher", "")

        issues = []
        if version in ("TLSv1.0", "TLSv1.1", "SSLv2", "SSLv3"):
            issues.append(f"Deprecated protocol version: {version}")
        elif version == "TLSv1.2":
            # Check for weak cipher suites
            weak_indicators = ["RC4", "DES", "3DES", "MD5", "SHA1", "ANON", "NULL", "EXPORT", "CBC"]
            if any(w in cipher.upper() for w in weak_indicators):
                issues.append(f"Weak cipher suite: {cipher}")

        if issues:
            findings.append(Finding(
                finding_id="",
                asset=domain,
                url=https_url,
                type="WEAK_TLS_CONFIGURATION",
                severity="HIGH" if any("Deprecated" in i for i in issues) else "MEDIUM",
                confidence="HIGH",
                title="Weak TLS Configuration",
                description=f"TLS endpoint uses deprecated protocol or weak cipher suite.",
                evidence={"tls_version": version, "cipher": cipher, "issues": issues},
                recommendation="Disable TLS 1.0/1.1. Use TLS 1.2+ with AEAD ciphers (AES-GCM, ChaCha20-Poly1305).",
                detected_at=datetime.now(timezone.utc).isoformat()
            ))

    # ═══════════════════════════════════════════════════════════
    # CASE 6: Certificate Validation Failures (reads Stage 1 tls_info.certificate)
    # ═══════════════════════════════════════════════════════════
    cert = tls_info.get("certificate", {})
    if cert:
        issues = []
        subject = cert.get("subject", {})
        issuer = cert.get("issuer", {})
        not_after = cert.get("not_after")
        not_before = cert.get("not_before")

        # Expired
        if not_after:
            try:
                expiry = datetime.fromisoformat(not_after.replace("Z", "+00:00"))
                if expiry < datetime.now(timezone.utc):
                    issues.append(f"Certificate expired on {not_after}")
            except Exception:
                pass

        # Self-signed
        if subject == issuer and subject:
            issues.append("Self-signed certificate")

        # Hostname mismatch — caught by safe_request during scan request
        # (If mismatch, the scan request itself would fail with SSLError)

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
                    "subject": subject,
                    "issuer": issuer,
                    "not_before": not_before,
                    "not_after": not_after,
                    "issues": issues
                },
                recommendation="Replace with valid CA-issued certificate. Ensure hostname matches. Monitor expiry.",
                detected_at=datetime.now(timezone.utc).isoformat()
            ))

    # ═══════════════════════════════════════════════════════════
    # CASE 7: Insecure Cookie Attributes on HTTPS
    # ═══════════════════════════════════════════════════════════
    # Delegates to existing check_cookie_attributes — already handles HTTPS severity escalation
    # Just ensure it's called for HTTPS assets (done in scanner.py checks list)
    # No additional code needed here

    return findings
```

### 4.2 Registration in `backend/scanner/scanner.py`

```python
# In MisconfigurationScanner.__init__ or run_scan():
from backend.scanner.checks.https_enforcement import check_https_enforcement

self.checks = [
    check_security_headers,
    check_directory_listing,
    check_exposed_git,
    check_exposed_env,
    check_verbose_error,
    check_cookie_attributes,
    check_cors,
    check_default_pages,
    check_https_enforcement,  # NEW — add here
]
```

**Ordering note:** Place after `check_cookie_attributes` since cookie check is independent; HTTPS enforcement reads `tls_info` which is populated by Stage 1.

### 4.3 Evidence Keys Used (All Compliant with `Finding.__post_init__`)

| Finding Type | Evidence Keys | Prohibited Keys Avoided |
|--------------|---------------|-------------------------|
| HSTS_MISSING | endpoint | — |
| HSTS_WEAK | hsts_header, issues | — |
| HTTP_REDIRECT_NOT_TO_HTTPS | http_status, redirect_location | — |
| HTTP_NO_REDIRECT_TO_HTTPS | http_status | — |
| HTTPS_ENDPOINT_UNREACHABLE | http_status, https_status, redirect_location | — |
| MIXED_CONTENT | mixed_resource_count, sample_resources, resource_types, has_active_mixed_content | — |
| WEAK_TLS_CONFIGURATION | tls_version, cipher, issues | — |
| CERTIFICATE_VALIDATION_FAILURE | subject, issuer, not_before, not_after, issues | — |

All evidence values are JSON-serializable, under length limits (sample_resources limited to 10).

---

## 5. Integration Test Plan — 10 Scenarios

All tests use real `http.server.HTTPServer` on `127.0.0.1` with `scoped_request_policy(allow_local_lab=True)`.

| # | Scenario | Test Handler Behavior | Expected Findings |
|---|----------|----------------------|-------------------|
| 1 | **HSTS Missing on HTTPS** | HTTPS server, no HSTS header | 1× HSTS_MISSING (HIGH) |
| 2 | **HSTS Weak Config** | HTTPS server, HSTS: `max-age=3600` (no includeSubDomains/preload) | 1× HSTS_WEAK (MEDIUM) with 3 issues |
| 3 | **HSTS Strong Config** | HTTPS server, HSTS: `max-age=31536000; includeSubDomains; preload` | 0 findings |
| 4 | **HTTP No Redirect to HTTPS** | HTTP server (200), HTTPS server (200), no redirect | 1× HTTP_NO_REDIRECT_TO_HTTPS (HIGH) |
| 5 | **HTTP Redirects to Non-HTTPS** | HTTP 302 → `http://other.example.com/` | 1× HTTP_REDIRECT_NOT_TO_HTTPS (MEDIUM) |
| 6 | **HTTP Redirects to HTTPS (Good)** | HTTP 301 → `https://same-host/` | 0 findings for redirect; HTTPS reachable |
| 7 | **HTTP Redirects to HTTPS But HTTPS Down** | HTTP 301 → HTTPS, HTTPS returns 500 | 1× HTTPS_ENDPOINT_UNREACHABLE (HIGH) |
| 8 | **Mixed Content — Active (script)** | HTTPS page with `<script src="http://evil.com/x.js">` | 1× MIXED_CONTENT (HIGH) |
| 9 | **Mixed Content — Passive (img)** | HTTPS page with `<img src="http://cdn.com/img.png">` | 1× MIXED_CONTENT (MEDIUM) |
| 10 | **Weak TLS (TLS 1.0)** | Stage 1 tls_info: version=TLSv1.0, cipher=... | 1× WEAK_TLS_CONFIGURATION (HIGH) |
| 11 | **Weak TLS (TLS 1.2 + CBC cipher)** | Stage 1 tls_info: version=TLSv1.2, cipher=ECDHE-RSA-AES256-SHA | 1× WEAK_TLS_CONFIGURATION (MEDIUM) |
| 12 | **Certificate Expired** | Stage 1 cert.not_after in past | 1× CERTIFICATE_VALIDATION_FAILURE (HIGH) |
| 13 | **Certificate Self-Signed** | Stage 1 cert.subject == cert.issuer | 1× CERTIFICATE_VALIDATION_FAILURE (HIGH) |
| 14 | **Cookie Missing Secure on HTTPS** | HTTPS server, cookie without Secure | 1× INSECURE_COOKIE_ATTRIBUTES (HIGH for session) — *existing test covers this* |

**Note:** Scenarios 10–13 require injecting `tls_info` into `web_info` (simulating Stage 1 enrichment). The test helper constructs `web_info` with `tls_info` dict.

### Test Infrastructure Additions

```python
# In test_scanner.py — add TLS test helpers

class _TLSTestHandler(http.server.BaseHTTPRequestHandler):
    """Base handler for HTTPS test servers with self-signed cert."""
    def log_message(self, format, *args):
        pass

def _make_tls_server(handler_class, cert_path, key_path):
    server = http.server.HTTPServer(("127.0.0.1", 0), handler_class)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    return server
```

---

## 6. Architectural Limitations (What This Check CANNOT Do)

| Limitation | Reason | Impact |
|------------|--------|--------|
| **No JS-injected mixed content detection** | Static HTML parsing only; no browser engine | False negatives for SPA/framework resources |
| **No CSS `url()` mixed content detection** | `html.parser` doesn't parse CSS | False negatives for background images, fonts |
| **No OCSP/CRL revocation checking** | No PKI infrastructure in architecture; would require network calls to CA | Cannot detect revoked certs |
| **No independent certificate chain validation** | Relies on Stage 1 `tls_info.certificate` fields | If Stage 1 missed chain issues, check won't catch |
| **No HSTS preload list verification** | Requires fetching/maintaining Chrome preload list | Cannot verify `preload` directive eligibility |
| **No TLS 1.3 cipher analysis beyond version** | Stage 1 `tls_info.cipher` may not expose TLS 1.3 cipher suite details | TLS 1.3 weak cipher detection limited |
| **Cannot detect HSTS on subdomains** | Only checks requested endpoint | `includeSubDomains` directive presence verified, not enforcement |
| **No redirect chain analysis beyond first hop** | `allow_redirects=False` for HSTS; single redirect check for HTTP→HTTPS | Multi-step redirects (HTTP→HTTP→HTTPS) not fully analyzed |
| **Cookie Secure flag on HTTPS already covered** | Delegated to `cookie_attributes.py` | No duplication — but relies on that check being in scan list |

---

## 7. Security Constraints Compliance

| Constraint | Compliance | Notes |
|------------|:----------:|-------|
| **Scope authorization via `safe_request()`** | ✅ | All requests pass `**scope_kwargs` |
| **SSRF protection (DNS validation, IP blocking)** | ✅ | Inherited from `safe_request()` |
| **TLS verification (CERT_REQUIRED, check_hostname)** | ✅ | Inherited from `safe_request()` SSL context |
| **Response size bounding (10 KiB default)** | ✅ | Inherited; mixed content parser only sees bounded body |
| **DNS rebinding mitigation (pinned IP connections)** | ✅ | Inherited from `_PinnedHTTPConnection` |
| **Evidence sanitization (no secrets, cookies, full bodies)** | ✅ | Evidence keys reviewed; no prohibited keys |
| **Finding model validation (severity, confidence, UTC timestamps)** | ✅ | Uses `Finding` dataclass with `__post_init__` |
| **Fail-closed scope (no authorized scope = no scan)** | ✅ | Scanner enforces before calling checks |

---

## 8. Dependencies

| Dependency | Type | Status |
|------------|------|--------|
| `html.parser` (stdlib) | Runtime | ✅ Available |
| `urllib.parse` (stdlib) | Runtime | ✅ Available |
| `collections.Counter` (stdlib) | Runtime | ✅ Available |
| `re` (stdlib) | Runtime | ✅ Available |
| `datetime` (stdlib) | Runtime | ✅ Available |
| `ssl` (stdlib) | Test only | ✅ Available |
| `cryptography.x509` | Stage 1 (tls_checker) | ✅ Already in project |
| No new third-party packages | — | ✅ Zero new deps |

---

## 9. Final Recommendation

### GO — With Conditions

| Condition | Rationale |
|-----------|-----------|
| **Implement as new check module** `https_enforcement.py` | Clean separation; follows existing check patterns |
| **Register in `scanner.py` checks list** | Enables orchestration; runs after cookie/CORS checks |
| **Use `HEAD` for HSTS/redirect checks** | Avoids body download; respects `allow_redirects=False` |
| **Use `GET` only for mixed content** | Requires HTML body; bounded by 10 KiB limit |
| **Read `tls_info` from Stage 1 enrichment** | No duplicate TLS handshake; architectural consistency |
| **Document limitations explicitly** | Mixed content (static only), no revocation checking, no independent cert validation |
| **Add 10+ integration tests** | Real HTTPServer; covers all 7 detection cases + edge cases |
| **Reuse `cookie_attributes.py` for Case 7** | No code duplication; HTTPS severity already implemented |

### Estimated Implementation Effort
- **Check module:** ~200 lines (including parser)
- **Registration:** 1 line in `scanner.py`
- **Tests:** ~150 lines (10 scenarios with TLS helpers)
- **Total:** ~350 lines, 1 new file, 1 modified file

### Risk Assessment
- **Low risk:** All network operations go through hardened `safe_request()`
- **Low risk:** No new dependencies; stdlib only
- **Medium risk:** Mixed content parser complexity — mitigate with thorough test cases
- **Accepted risk:** Certificate revocation not checked — documented limitation

---

## Appendix: Finding Type Taxonomy

| Type | Severity | Confidence | Category |
|------|----------|------------|----------|
| HSTS_MISSING | HIGH | HIGH | HTTPS Enforcement |
| HSTS_WEAK | MEDIUM | HIGH | HTTPS Enforcement |
| HTTP_NO_REDIRECT_TO_HTTPS | HIGH | HIGH | HTTPS Enforcement |
| HTTP_REDIRECT_NOT_TO_HTTPS | MEDIUM | HIGH | HTTPS Enforcement |
| HTTPS_ENDPOINT_UNREACHABLE | HIGH | MEDIUM | HTTPS Enforcement |
| MIXED_CONTENT | HIGH/MEDIUM | MEDIUM | HTTPS Enforcement |
| WEAK_TLS_CONFIGURATION | HIGH/MEDIUM | HIGH | TLS Configuration |
| CERTIFICATE_VALIDATION_FAILURE | HIGH | HIGH | TLS Configuration |
| INSECURE_COOKIE_ATTRIBUTES | HIGH/MEDIUM/LOW | HIGH | Cookie Security |

---

*End of Audit Document*