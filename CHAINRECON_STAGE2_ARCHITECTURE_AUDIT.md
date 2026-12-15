# ChainRecon Stage 2 Architecture Audit & Feasibility Assessment
**Date:** 2026-12-14
**Scope:** READ-ONLY assessment of Stage 2 MisconfigurationScanner for adding 6 new misconfiguration checks
**Constraints:** No modifications, no mocks, real HTTP servers only, preserve all security policies

---

## 1. Current Stage 2 Architecture and Execution Flow

### 1.1 High-Level Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         ChainRecon Stage 2 Pipeline                         │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  Asset Discovery (Stage 1)                                                  │
│       │                                                                     │
│       ▼                                                                     │
│  ┌──────────────────────────────────────────┐                              │
│  │ data/assets/asset_list.json              │                              │
│  │ { assets: [ {url, source, ...}, ... ] }  │                              │
│  └──────────────────────────────────────────┘                              │
│       │                                                                     │
│       ▼                                                                     │
│  ┌──────────────────────────────────────────┐                              │
│  │ MisconfigurationScanner                  │                              │
│  │   ├── load_assets()                      │                              │
│  │   ├── deduplicate_assets()               │                              │
│  │   ├── validate_scope() → ScopeManager    │                              │
│  │   ├── run_checks()                       │                              │
│  │   │   ├── _check_security_headers()      │                              │
│  │   │   ├── _check_exposed_git()           │                              │
│  │   │   ├── _check_directory_listing()     │                              │
│  │   │   ├── _check_exposed_env()           │                              │
│  │   │   └── _check_verbose_errors()        │                              │
│  │   ├── assign_finding_ids()               │                              │
│  │   └── save_findings() → findings.json    │                              │
│  └──────────────────────────────────────────┘                              │
│       │                                                                     │
│       ▼                                                                     │
│  data/findings/findings.json                                                │
│  { metadata: {...}, findings: [Finding, ...] }                             │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

### 1.2 Detailed Execution Flow (`backend/scanner/scanner.py`)

#### **Phase 1: Asset Loading & Deduplication** (lines 53-90)
```python
def load_assets(self, assets_file: str) -> List[Dict[str, Any]]:
    # Reads JSON from assets_file
    # Validates structure: {"assets": [...]}
    # Returns list of asset dicts
```

#### **Phase 2: Deduplication** (lines 92-130)
```python
def deduplicate_assets(self, assets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    # Normalizes URLs: strips trailing slash, lowercases host
    # Deduplicates by (scheme, netloc, path) tuple
    # Logs deduplication stats
```

#### **Phase 3: Scope Validation** (lines 132-170)
```python
def validate_scope(self, assets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    # Uses ScopeManager(config) to check each asset
    # Filters out unauthorized assets (fail-closed)
    # Returns only in-scope assets
```

#### **Phase 4: Check Orchestration** (lines 172-300)
```python
def run_checks(self, assets: List[Dict[str, Any]]) -> List[Finding]:
    # Iterates each asset
    # For each check: wraps in try/except, logs errors, continues
    # Each check returns List[Finding] or raises
    # Aggregate all findings
```

**Check Invocation Pattern (lines 200-280):**
```python
for asset in assets:
    base_url = asset["url"]

    # Security Headers Check
    findings.extend(self._check_security_headers(base_url, asset))

    # Exposed Git Check
    findings.extend(self._check_exposed_git(base_url, asset))

    # Directory Listing Check
    findings.extend(self._check_directory_listing(base_url, asset))

    # Exposed .env Check
    findings.extend(self._check_exposed_env(base_url, asset))

    # Verbose Errors Check
    findings.extend(self._check_verbose_errors(base_url, asset))
```

#### **Phase 5: Finding ID Assignment** (lines 302-330)
```python
def assign_finding_ids(self, findings: List[Finding]) -> List[Finding]:
    # Deterministic SHA-256 based on: type, asset_url, evidence
    # finding.finding_id = hash[:16]
    # Enables correlation in Stage 3
```

#### **Phase 6: Output** (lines 332-370)
```python
def save_findings(self, findings: List[Finding], output_file: str) -> None:
    # Uses output.save_findings() - atomic write with temp file + fsync
    # Serializes Finding objects via to_dict()
```

### 1.3 Finding Data Model (`backend/scanner/models.py`)

```python
@dataclass
class Finding:
    finding_type: str              # e.g., "exposed_git", "directory_listing"
    severity: Severity             # Enum: CRITICAL, HIGH, MEDIUM, LOW, INFO
    confidence: Confidence         # Enum: HIGH, MEDIUM, LOW
    asset_url: str                 # Full URL where finding was detected
    evidence: Dict[str, Any]       # Check-specific evidence (validated)
    description: str               # Human-readable description
    remediation: str               # Suggested fix
    finding_id: str = ""           # SHA-256 hash (16 chars) - assigned post-creation
    timestamp: str = ""            # ISO 8601 UTC
```

**Validation Rules (Finding.validate()):**
- Prohibited evidence keys: `"raw_response"`, `"raw_body"`, `"full_response"`, `"response_text"`, `"body"`, `"content"`, `"html"`
- Max string length: 2048 characters
- All values must be JSON-serializable
- `asset_url` must parse via `parse_and_validate_url()` (scope + safety)
- Severity/Confidence must be valid enum values

### 1.4 HTTP Request Layer (`backend/utils/http.py`)

**`safe_request()`** - Single entry point for ALL outbound HTTP:
- **Scope enforcement**: Uses `scoped_request_policy()` with AppConfig/ScopeManager
- **SSRF protection**: DNS resolution → IP validation → blocked range checks
- **TLS verification**: Certificate pinning support, hostname verification
- **No auto-redirects**: Default `follow_redirects=False`, max 3 hops if enabled
- **Body limits**: 10 KiB default (`MAX_RESPONSE_BODY_BYTES`)
- **Certificate verification**: Enabled by default
- **Permitted methods**: GET, HEAD, OPTIONS only
- **Timeout**: 3 seconds default

**Key policy functions:**
- `scoped_request_policy(config, url)` - Returns `RequestPolicy` with validated target
- `RequestPolicy` contains: authorized host, resolved IPs, allowed schemes/methods, redirect policy

### 1.5 Current Check Implementations

| Check | File | Paths Tested | Detection Method | Evidence Keys |
|-------|------|--------------|------------------|---------------|
| Security Headers | `security_headers.py` | `/` (HEAD then GET) | Missing: HSTS, CSP, X-Content-Type-Options | `missing_headers` |
| Exposed Git | `exposed_git.py` | `/.git/HEAD` | "ref:" or "refs/heads/" in response | `path`, `status_code`, `response_indicator` |
| Directory Listing | `directory_listing.py` | `/`, `/config/`, `/docs/`, `/uploads/`, `/static/` | "index of" in `<title>` or `<h1>` | `path`, `status_code`, `directory_listing_detected` |
| Exposed .env | `exposed_env.py` | `/.env` | Contains `=` with DB_/APP_/SECRET patterns | `path`, `status_code`, `content_type` |
| Verbose Errors | `verbose_error.py` | `/`, `/.this_should_404_test` | Traceback/stack trace/fatal error indicators | `path`, `status_code`, `indicator` |

---

## 2. Feasibility Assessment for 6 Proposed Checks

### 2.1 CORS Misconfiguration Check

**Feasibility: HIGH** ✅

| Aspect | Assessment |
|--------|------------|
| **Architecture Fit** | Excellent - follows existing check pattern exactly |
| **HTTP Method** | Requires OPTIONS (already in `PERMITTED_HTTP_METHODS`) |
| **Scope/Safety** | Same as existing checks - uses `safe_request()` |
| **Evidence Structure** | Compatible with Finding validation rules |
| **Testability** | Real HTTP server can test `Access-Control-Allow-Origin: *` with credentials |

**Implementation Approach:**
- New file: `backend/scanner/checks/cors.py`
- Test paths: `/` and `/api/` (common API endpoints)
- Send OPTIONS with `Origin: https://evil.com` header
- Check for: `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`
- Check for: `Access-Control-Allow-Origin: https://evil.com` (reflection)
- Evidence: `{path, status_code, acao_header, acac_header, vulnerability_type}`

**Risk Level:** LOW - Read-only OPTIONS request, no state change

---

### 2.2 HTTP Methods Misconfiguration Check

**Feasibility: MEDIUM** ⚠️

| Aspect | Assessment |
|--------|------------|
| **Architecture Fit** | Excellent - follows existing check pattern |
| **HTTP Methods** | Requires testing PUT, DELETE, TRACE, CONNECT - **NOT in permitted methods** |
| **Scope/Safety** | **CRITICAL ISSUE**: Current `PERMITTED_HTTP_METHODS = ("GET", "HEAD", "OPTIONS")` |
| **Evidence Structure** | Compatible |

**Critical Blocker:** The scanner's HTTP layer **explicitly prohibits** destructive methods. From `config.py:45`:
```python
PERMITTED_HTTP_METHODS: Tuple[str, ...] = ("GET", "HEAD", "OPTIONS")
```

And `safe_request()` validates against this list.

**Options:**
1. **Extend PERMITTED_HTTP_METHODS** - Requires security review, adds attack surface
2. **Use HEAD/OPTIONS only** - Limited detection (can't confirm PUT/DELETE actually work)
3. **Separate "active" scanner mode** - New configuration flag for authorized testing only

**Recommendation:** Implement as **read-only detection via OPTIONS** first:
- Send `OPTIONS /` and parse `Allow` header
- Check for dangerous methods in `Allow: GET, HEAD, PUT, DELETE, TRACE`
- Evidence: `{path, status_code, allow_header, dangerous_methods_detected}`

**Full active testing** (sending PUT/DELETE) requires separate architectural decision and explicit user opt-in.

---

### 2.3 Cookie Security Attributes Check

**Feasibility: HIGH** ✅

| Aspect | Assessment |
|--------|------------|
| **Architecture Fit** | Excellent - fits existing pattern |
| **HTTP Method** | GET/HEAD (existing permitted methods) |
| **Scope/Safety** | Same as existing checks |
| **Evidence Structure** | Compatible |

**Implementation Approach:**
- New file: `backend/scanner/checks/cookie_attributes.py`
- Test path: `/` (and optionally `/login`, `/auth`)
- Make GET request, parse `Set-Cookie` headers from response
- Check each cookie for:
  - Missing `Secure` flag (on HTTPS)
  - Missing `HttpOnly` flag
  - Missing `SameSite` attribute (or `SameSite=None` without `Secure`)
  - `SameSite=None` with `Secure` (valid for cross-site but risky)
- Evidence: `{path, status_code, cookies_analyzed: [{name, secure, httponly, samesite, issues}]}`

**Risk Level:** LOW - Passive analysis of response headers

---

### 2.4 HTTPS Enforcement Check

**Feasibility: HIGH** ✅

| Aspect | Assessment |
|--------|------------|
| **Architecture Fit** | Excellent - fits existing pattern |
| **HTTP Method** | GET/HEAD |
| **Scope/Safety** | Same as existing checks |
| **Evidence Structure** | Compatible |

**Implementation Approach:**
- New file: `backend/scanner/checks/https_enforcement.py`
- For each asset URL:
  - If HTTP: Check if HTTPS version exists and redirects properly
  - If HTTPS: Check for HSTS header (`Strict-Transport-Security`)
  - Check for mixed content indicators
- Evidence: `{original_url, https_available, hsts_present, hsts_max_age, redirect_chain, mixed_content_indicators}`

**Note:** Partially overlaps with `security_headers.py` HSTS check - should coordinate or extend that check rather than duplicate.

---

### 2.5 Default Pages Check

**Feasibility: HIGH** ✅

| Aspect | Assessment |
|--------|------------|
| **Architecture Fit** | Excellent - nearly identical to `directory_listing.py` |
| **HTTP Method** | GET/HEAD |
| **Scope/Safety** | Same as existing checks |
| **Evidence Structure** | Compatible |

**Implementation Approach:**
- New file: `backend/scanner/checks/default_pages.py`
- Test common default page paths:
  - `/index.html`, `/index.htm`, `/default.html`, `/default.htm`
  - `/welcome.html`, `/home.html`, `/test.html`
  - Server-specific: `/apache2-default/`, `/nginx/`, `/iisstart.htm`
  - Framework-specific: `/rails/info/properties`, `/phpinfo.php`
- Detect via: Known content patterns, titles, generator meta tags
- Evidence: `{path, status_code, page_type, detection_method, server_software}`

**Risk Level:** LOW - Passive GET requests

---

### 2.6 Debug Mode / Information Disclosure Check

**Feasibility: HIGH** ✅

| Aspect | Assessment |
|--------|------------|
| **Architecture Fit** | Excellent - similar to `verbose_error.py` |
| **HTTP Method** | GET/HEAD |
| **Scope/Safety** | Same as existing checks |
| **Evidence Structure** | Compatible |

**Implementation Approach:**
- New file: `backend/scanner/checks/debug_mode.py`
- Test paths that commonly expose debug info:
  - `/actuator`, `/actuator/health`, `/actuator/info` (Spring Boot)
  - `/debug`, `/debug/vars` (Go expvar)
  - `/api/debug`, `/api/_debug`
  - `/.well-known/debug`
  - Framework-specific: `/rails/info/routes`, `/laravel/debug`, `/django/debug`
  - PHP: `/?debug=1`, `/?XDEBUG_PROFILE=1`
- Detect via: JSON responses with sensitive keys, stack traces, environment dumps
- Evidence: `{path, status_code, debug_endpoint_type, indicators_found, sample_data}`

**Risk Level:** LOW - Passive GET requests

---

### 2.7 Feasibility Summary Matrix

| Check | Feasibility | Blocker | Effort | Priority |
|-------|-------------|---------|--------|----------|
| CORS Misconfiguration | ✅ HIGH | None | Low | 1 |
| HTTP Methods | ⚠️ MEDIUM | Permitted methods list | Medium | 3 |
| Cookie Attributes | ✅ HIGH | None | Low | 2 |
| HTTPS Enforcement | ✅ HIGH | Overlaps security_headers | Low | 4 |
| Default Pages | ✅ HIGH | None | Low | 5 |
| Debug Mode | ✅ HIGH | None | Low | 6 |

---

## 3. Recommended Implementation Order

### Phase 1: Quick Wins (No Architectural Changes)
1. **Cookie Security Attributes** - Pure passive analysis, high value
2. **CORS Misconfiguration** - Uses existing OPTIONS method, high impact
3. **Default Pages** - Nearly identical to directory_listing pattern

### Phase 2: Moderate Effort
4. **HTTPS Enforcement** - Extend/coordinate with security_headers check
5. **Debug Mode** - Similar to verbose_errors, more endpoints

### Phase 3: Requires Architecture Decision
6. **HTTP Methods** - Requires decision on permitted methods expansion or OPTIONS-only approach

**Rationale:** Start with checks that require zero changes to HTTP layer or config. All Phase 1 checks use existing permitted methods (GET, HEAD, OPTIONS) and fit the exact same pattern as existing checks.

---

## 4. Exact Files and Integration Points for First Check (Cookie Attributes)

### 4.1 New Files to Create

| File | Purpose |
|------|---------|
| `backend/scanner/checks/cookie_attributes.py` | Main check implementation |

### 4.2 Existing Files to Modify

| File | Change |
|------|--------|
| `backend/scanner/scanner.py` | Import and invoke `_check_cookie_attributes()` in `run_checks()` |
| `backend/scanner/__init__.py` | Export new check function (if module exports exist) |

### 4.3 Integration Points in `scanner.py`

**Line ~35 (imports):**
```python
from backend.scanner.checks.cookie_attributes import check_cookie_attributes
```

**Line ~260 (in run_checks loop):**
```python
# After _check_verbose_errors
findings.extend(self._check_cookie_attributes(base_url, asset))
```

**New method in MisconfigurationScanner class (after line ~280):**
```python
def _check_cookie_attributes(self, base_url: str, asset: Dict[str, Any]) -> List[Finding]:
    return check_cookie_attributes(base_url, asset, self.config)
```

### 4.4 Check Function Signature (matching existing pattern)

```python
# backend/scanner/checks/cookie_attributes.py
def check_cookie_attributes(
    base_url: str,
    asset: Dict[str, Any],
    config: Optional[AppConfig] = None
) -> List[Finding]:
    """
    Checks for insecure cookie attributes on the target.
    Returns list of Finding objects.
    """
```

### 4.5 Evidence Structure (must comply with Finding.validate())

```python
evidence = {
    "path": "/",                           # str, ≤2048 chars
    "status_code": 200,                    # int
    "cookies_analyzed": [                  # list of dicts
        {
            "name": "session_id",          # str, ≤2048 chars
            "secure": False,               # bool
            "httponly": False,             # bool
            "samesite": "None",            # str or None
            "issues": [                    # list of str
                "Missing Secure flag on HTTPS",
                "Missing HttpOnly flag",
                "SameSite=None without Secure"
            ]
        }
    ],
    "insecure_cookie_count": 2             # int
}
```

**Prohibited keys (enforced by Finding.validate()):** `raw_response`, `raw_body`, `full_response`, `response_text`, `body`, `content`, `html`

---

## 5. Security Risks and Mitigations

### 5.1 Risk: Expanding Permitted HTTP Methods (for HTTP Methods check)

| Risk | Mitigation |
|------|------------|
| **SSRF amplification** - PUT/DELETE could modify internal services | Keep PERMITTED_HTTP_METHODS restrictive; use OPTIONS-only detection |
| **State modification** - Accidental data deletion on test targets | Never enable destructive methods by default; require explicit `--active-scan` flag |
| **Policy bypass** - Malicious config could enable dangerous methods | AppConfig validation rejects unknown methods; fail-closed defaults |

**Decision Required:** Do NOT expand PERMITTED_HTTP_METHODS without explicit user consent and security review.

---

### 5.2 Risk: Cookie Attribute Exposure in Evidence

| Risk | Mitigation |
|------|------------|
| **Session cookie leakage** - Evidence could contain real session values | Finding.validate() prohibits `raw_response`, `raw_body`, `body`, `content`, `html`; only store cookie names and attributes, NEVER values |
| **PII in cookie names** | Cookie names are typically generic (session_id, csrf_token); truncate if needed |

**Implementation Rule:** Evidence MUST only contain cookie metadata (name, flags), never cookie values.

---

### 5.3 Risk: CORS Testing with Malicious Origins

| Risk | Mitigation |
|------|------------|
| **Origin reflection testing** - Sending `Origin: https://evil.com` could be logged by target | Use clearly test-only origins (`https://chainrecon-test.invalid`); single request per asset |
| **Credential exposure** - Testing with `credentials: include` | Never send actual credentials; only test header reflection |

---

### 5.4 Risk: Scope Bypass via New Checks

| Risk | Mitigation |
|------|------------|
| **New check bypasses ScopeManager** | All checks MUST use `safe_request()` which enforces scope via `scoped_request_policy()` |
| **Asset URL manipulation** | `parse_and_validate_url()` called in Finding.validate() and safe_request() |

**Enforcement:** Code review must verify every new check uses `safe_request()` exclusively.

---

### 5.5 Risk: Test Server Binding to 0.0.0.0

| Risk | Mitigation |
|------|------------|
| **Integration test server exposed on network** | Tests MUST bind to `127.0.0.1` ONLY (see `test_scanner.py:288`: `server = HTTPServer(('127.0.0.1', 0), ...)`) |

**Verification:** All existing integration tests correctly bind to localhost. New tests must follow same pattern.

---

## 6. Genuine Integration Test Plan (Real HTTP Servers Only)

### 6.1 Test Infrastructure (Existing Pattern)

From `tests/scanner/test_scanner.py`:
- Uses `http.server.HTTPServer` on `127.0.0.1` with ephemeral port
- Custom handlers: `_VulnerableTestHandler` and `_HardenedTestHandler`
- Real HTTP requests via `safe_request()` (no mocks)
- `setUpClass`/`tearDownClass` for server lifecycle

### 6.2 Test Handler Extensions Needed

**For Cookie Attributes Check:**
```python
class _VulnerableTestHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            # Vulnerable: no Secure, no HttpOnly, no SameSite
            self.send_header("Set-Cookie", "session=abc123; Path=/")
            # Vulnerable: SameSite=None without Secure
            self.send_header("Set-Cookie", "tracking=xyz; Path=/; SameSite=None")
        ...
```

```python
class _HardenedTestHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            # Secure: all flags present
            self.send_header("Set-Cookie", "session=abc123; Path=/; Secure; HttpOnly; SameSite=Strict")
        ...
```

**For CORS Check:**
```python
def do_OPTIONS(self):
    if self.path == "/":
        # Vulnerable: reflects any origin with credentials
        origin = self.headers.get("Origin", "")
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Credentials", "true")
    ...
```

**For Default Pages Check:**
```python
def do_GET(self):
    if self.path in ["/index.html", "/default.htm", "/welcome.html"]:
        # Serve default page content
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"<html><title>Welcome to Apache</title></html>")
    ...
```

**For Debug Mode Check:**
```python
def do_GET(self):
    if self.path == "/actuator/health":
        # Spring Boot actuator exposed
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status":"UP","details":{"db":"password=secret"}}')
    elif self.path == "/debug/vars":
        # Go expvar
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"memstats":{"Alloc":12345}}')
    ...
```

### 6.3 Test Cases Per Check

| Check | Vulnerable Test | Hardened Test | Edge Cases |
|-------|-----------------|---------------|------------|
| Cookie Attributes | Missing Secure, HttpOnly, SameSite | All flags present | SameSite=None with/without Secure; multiple cookies |
| CORS | `ACAO: *` + `ACAC: true`; Origin reflection | Restrictive origins; no credentials | Preflight caching; multiple origins |
| Default Pages | Serves known default pages | 404 on default paths | Case sensitivity; trailing slashes |
| Debug Mode | Actuator, expvar, rails/info exposed | 404 on debug paths | Authenticated debug endpoints |
| HTTPS Enforcement | HTTP no redirect; no HSTS | HTTPS + HSTS + redirect | Mixed content; subdomain HSTS |

### 6.4 Test Execution Requirements

- **No mocks** - All tests use real `HTTPServer` on `127.0.0.1`
- **Scope config** - Tests must configure `AppConfig` with `allow_local_lab=True` and `target_domain=127.0.0.1`
- **Cleanup** - `tearDownClass` must shut down server thread
- **Timeout** - Respect `HTTP_TIMEOUT` (3s) in test assertions

---

## 7. Architectural Problems to Address Before Implementation

### 7.1 Code Duplication in Check Boilerplate

**Problem:** Each check reimplements:
- `safe_request()` call with error handling
- URL joining logic (`urljoin(base_url, path)`)
- Finding creation with evidence validation
- Timestamp generation
- Severity/confidence assignment

**Solution:** Extract common base class or helper functions:
```python
# backend/scanner/checks/base.py (proposed)
class BaseCheck:
    def __init__(self, config: AppConfig):
        self.config = config

    def make_request(self, base_url: str, path: str, method: str = "GET", **kwargs):
        # Centralized safe_request with error handling
        ...

    def create_finding(self, finding_type: str, asset_url: str, evidence: dict, ...):
        # Centralized Finding creation with validation
        ...
```

### 7.2 No Check Registry / Plugin System

**Problem:** `scanner.py` hardcodes check invocation (lines 200-280). Adding a check requires modifying core scanner.

**Solution:** Implement check registry:
```python
# backend/scanner/checks/__init__.py
CHECK_REGISTRY = {
    "security_headers": check_security_headers,
    "exposed_git": check_exposed_git,
    "directory_listing": check_directory_listing,
    "exposed_env": check_exposed_env,
    "verbose_errors": check_verbose_errors,
    # New checks auto-registered here
}

# scanner.py
for check_name, check_func in CHECK_REGISTRY.items():
    findings.extend(check_func(base_url, asset, self.config))
```

### 7.3 Evidence Schema Not Documented/Enforced

**Problem:** Each check invents its own evidence keys. No schema validation beyond prohibited keys and length limits.

**Solution:** Define evidence schemas per finding type (JSON Schema or Pydantic models) for:
- Consistency
- Stage 3 correlation reliability
- Documentation

### 7.4 HTTP Methods Limitation Blocks Active Testing

**Problem:** `PERMITTED_HTTP_METHODS = ("GET", "HEAD", "OPTIONS")` prevents legitimate security testing (PUT, DELETE, TRACE detection).

**Solution:** Add explicit configuration for "active scan mode":
```python
# AppConfig addition
active_scan_mode: bool = False
active_scan_permitted_methods: Tuple[str, ...] = ()

# Validation: active_scan_mode requires explicit authorization + confirmation
```

**Decision Required:** This is a policy decision, not a code issue.

### 7.5 No Check-Level Configuration

**Problem:** All checks use global config (timeout, body limits). Some checks need different parameters (e.g., CORS needs custom Origin header).

**Solution:** Allow check-specific config via AppConfig or check kwargs:
```python
def check_cors(base_url, asset, config, test_origins=None):
    test_origins = test_origins or config.cors_test_origins
    ...
```

### 7.6 Finding ID Determinism Depends on Evidence Serialization Order

**Problem:** `assign_finding_ids()` uses `json.dumps(evidence, sort_keys=True)` but dict order in Python 3.7+ is insertion order. If evidence construction order varies, finding_id changes.

**Status:** Partially addressed in Phase 1 (deterministic ordering), but verify all checks construct evidence dicts with consistent key order.

### 7.7 Integration Test Coverage Gaps

**Problem:** Only 5 checks exist; test handlers only cover those 5. New checks need test handler extensions.

**Solution:** Extend `_VulnerableTestHandler` and `_HardenedTestHandler` BEFORE implementing each check (TDD approach).

### 7.8 Correlation Rule Alignment (Stage 3)

**Problem:** New finding types need corresponding correlation rules in `rules/correlation_rules.json` for Stage 3 value.

**Solution:** Plan correlation rules alongside check implementation:
- Each new finding_type should have at least one correlation rule
- Rules should reference the new evidence keys

---

## 8. Conclusion and Next Steps

### Immediate Actionable Items (READ-ONLY Phase Complete)

1. **User Approval Required** for:
   - Implementation order (Phase 1: Cookie Attributes → CORS → Default Pages)
   - HTTP Methods check approach (OPTIONS-only vs. active scan mode)
   - Whether to implement check registry refactor first

2. **Pre-Implementation Tasks** (still READ-ONLY):
   - Extend test handlers in `test_scanner.py` for new vulnerable/hardened scenarios
   - Design evidence schemas for each new finding type
   - Plan correlation rules for Stage 3

3. **Security Review Required** for:
   - Any expansion of `PERMITTED_HTTP_METHODS`
   - Active scan mode design
   - Cookie evidence handling (ensure no values leaked)

### Files Ready for Implementation (After Approval)

| Check | New Check File | scanner.py Integration | Test Handler Extensions |
|-------|----------------|------------------------|------------------------|
| Cookie Attributes | `checks/cookie_attributes.py` | Import + `_check_cookie_attributes()` | `_VulnerableTestHandler`/`_HardenedTestHandler` cookie headers |
| CORS | `checks/cors.py` | Import + `_check_cors()` | OPTIONS handler with Origin reflection |
| Default Pages | `checks/default_pages.py` | Import + `_check_default_pages()` | GET handlers for common default paths |
| HTTPS Enforcement | `checks/https_enforcement.py` | Import + `_check_https_enforcement()` | HTTP→HTTPS redirect, HSTS headers |
| Debug Mode | `checks/debug_mode.py` | Import + `_check_debug_mode()` | Actuator/expvar/debug endpoints |
| HTTP Methods | `checks/http_methods.py` | Import + `_check_http_methods()` | OPTIONS Allow header; optional active mode |

---

**This audit is complete. Awaiting user approval to proceed with implementation Phase 1.**