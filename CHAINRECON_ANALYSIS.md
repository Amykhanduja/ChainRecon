# ChainRecon Project Analysis

## Overview

ChainRecon is a modular, multi-stage security assessment pipeline designed for comprehensive attack surface discovery and vulnerability identification. The system operates through four sequential stages:

1. **Asset Discovery** - Identifies all potential assets across the attack surface
2. **Misconfiguration Scanner** - Detects security misconfigurations in identified assets
3. **Attack-Chain Correlation** - Correlates findings across stages to identify attack paths
4. **Reporting** - Generates JSON output files for findings and attack chains

The system enforces strict security boundaries with fail-closed configurations and non-destructive operations.

## Architecture Details

### Stage 1: Asset Discovery (Completed)

**Purpose**: Establish a consolidated attack surface map using conservative remote probing and offline data processing.

**Key Components**:
- **Subdomain Discovery**: Uses Subfinder, crt.sh, and Wayback Machine APIs
- **Normalization & DNS**: Filters out-of-scope assets and performs IPv4 resolution
- **HTTP/HTTPS Probing**: Safely determines web service availability through centralized secure request layer
- **Service Discovery**: Parses Nmap XML output to enrich assets with port/service data
- **Web Technology Fingerprinting**: Pattern matching for server/framework identification
- **TLS Checking**: Collects X.509 certificate metadata using a non-validating TLS wrapper with pinned-IP/SNI handling
- **Cloud Storage Checks**: Identifies public AWS S3, Azure Blob, and GCS endpoints via safe HEAD requests

**Security Constraints**:
- Fail-closed scope configuration (explicit authorization required)
- Always-blocked destinations (cloud metadata, link-local, multicast, reserved ranges)
- Local-lab mode restriction (loopback/::1 only when enabled)

**Key Files**:
- `backend/config.py`: Central AppConfig with fail-closed validation and scope management
- `backend/discovery/discovery.py`: Stage 1 orchestrator
- `backend/discovery/http_probe.py`: HTTP probing with 9 TLS/HTTP case handling
- `backend/discovery/models.py`: Asset dataclass with comprehensive validation
- `backend/discovery/normalization.py`: Hostname normalization and subdomain validation
- `backend/discovery/output.py`: save_assets() for JSON output
- `backend/discovery/fingerprint.py`: Web technology fingerprinting
- `backend/discovery/tls_checker.py`: TLS certificate metadata extraction (non-validating wrapper with pinned IP)
- `backend/discovery/cloud_storage.py`: Cloud storage exposure checks (safe HEAD only)

**Data Flow**:
- Discovers assets → saves to `data/assets/asset_list.json`

### Stage 2: Misconfiguration Scanner (Completed)

**Purpose**: Detect security misconfigurations in identified assets through 5 registered checks.

**Implemented Checks**:
1. **Directory Listing** - Detects directory listing enabled on web servers
2. **Exposed Environment Variables** - Identifies environment variables leaked in responses
3. **Exposed Git Repository** - Detects accessible .git directories
4. **Security Headers** - Verifies presence of critical security headers
5. **Verbose Error Messages** - Identifies detailed error messages/stack traces

**Key Files**:
- `backend/scanner/scanner.py`: Main scanner orchestrator
- `backend/scanner/models.py`: Finding dataclass with evidence validation
- `backend/scanner/output.py`: Atomic save_findings() using tempfile+os.replace()
- `backend/scanner/checks/`:
  - `directory_listing.py`
  - `exposed_env.py`
  - `exposed_git.py`
  - `security_headers.py`
  - `verbose_error.py`

**Security Model**:
- Uses centralized `safe_request` from `backend/utils/http.py` for all HTTP operations
- Enforces scope and security policies at every HTTP interaction point
- Non-destructive checks only (no secret extraction, no credential use)

**Data Flow**:
- Scanner findings saved to `data/findings/findings.json`

### Stage 3: Attack-Chain Correlation (Not Implemented)

**Current State**: Empty correlation rules defined in `rules/correlation_rules.json` with `{"rules": []}`. The `backend/correlation/__init__.py` and `tests/correlation/__init__.py` are empty placeholder files.

**Need**: Implementation of correlation engine to connect findings across stages and identify attack paths.

**Architectural Role** (Planned):
- Should correlate asset data with finding data to identify potential attack paths
- Builds upon the four-stage data contracts:
  - `asset_list.json` → `findings.json` → `attack_chains.json` → reporting output

### Stage 4: Reporting (Not Implemented)

**Current State**: Empty implementation in `backend/reporting/__init__.py`.

**Need**: Reporting component to output correlated attack chains in JSON format.

**Key Files**:
- `backend/reporting/__init__.py`: Empty - needs implementation

## Security Model Details

### Fail-Closed Scope Configuration
- Defaults to no authorization (fail-closed)
- Explicitly authorized domains/IPs only via `authorized_domains`, `authorized_ips`
- Must explicitly enable local-lab mode via `allow_local_lab=True`
- Local-lab mode restricts to loopback/::1 by default (127.0.0.0/8, ::1/128)

### Provider Authorization (Separate from Target Scope)
- `authorized_provider_domains`: Explicitly authorized OSINT provider hostnames (e.g., "crt.sh", "web.archive.org")
- Distinct from assessment target scope (`authorized_domains`, `authorized_ips`)
- Provider requests use `is_provider_request=True` flag in `safe_request()`
- Provider mode validates against `authorized_provider_domains` only; `local_lab` and `authorized_ips` are NOT used
- Provider requests MUST have an explicit valid AppConfig with `authorized_provider_domains` configured

### Always-Blocked Destinations (Never Bypassed)
- **Hostnames**: `metadata.google.internal`, `metadata`, `instance-data`
- **Specific IPs**: `169.254.169.254` (AWS/GCP/Azure IMDS), `169.254.170.2` (AWS ECS), `fd00:ec2::254` (AWS IPv6 IMDS), `100.100.100.200` (Alibaba Cloud)
- **CIDR Ranges**:
  - `169.254.0.0/16` (IPv4 Link-Local & Cloud Metadata)
  - `fe80::/10` (IPv6 Link-Local)
  - `0.0.0.0/8` (IPv4 "This" network / Unspecified)
  - `::/128` (IPv6 Unspecified)
  - `224.0.0.0/4` (IPv4 Multicast)
  - `ff00::/8` (IPv6 Multicast)
  - `255.255.255.255/32` (IPv4 Limited Broadcast)
  - `240.0.0.0/4` (IPv4 Reserved)

### Local-Lab Networks (Default: Loopback Only)
- **Default**: `127.0.0.0/8` and `::1/128` only
- RFC 1918 private networks (10/8, 172.16/12, 192.168/16) are NOT enabled by default
- Can be extended via `local_lab_allowed_networks` in AppConfig
- Even when enabled, always-blocked destinations remain unconditionally blocked

### IPv6 Transition/Embedded Address Blocking
- IPv4-mapped IPv6 (`::ffff:0:0/96`)
- 6to4 (`2002::/16`)
- Teredo (`2001:0000::/32` including both server and bitwise-complemented client IPv4)
- CGNAT (`100.64.0.0/10`)
- ULA (`fc00::/7`)

### HTTP Security Enforcement
Central `safe_request` utility enforces:
- Scope validation via `is_host_in_scope` (target mode) or provider domain validation (provider mode)
- Security defaults (HTTPS-first, bounded GET fallback)
- Anti-SSRF protection with IP pinning (resolve once → connect to pinned IP)
- DNS rebinding mitigation (SNI set to hostname, connection to pinned IP)
- Redirect handling with maximum body size limits
- TLS verification (`ssl.CERT_REQUIRED` + `check_hostname=True` + system CA bundle) for HTTP probing and scanner checks
- Timeout enforcement
- HTTPS-to-HTTP downgrade blocking on redirects

### Provider-Mode Redirect Policy
- **Same-host policy**: Provider redirects MUST remain on the same hostname (prevents open redirects from provider endpoints to other authorized providers)
- Cross-host redirects from provider endpoints are rejected
- Defense-in-depth: redirect target also verified against `authorized_provider_domains`
- `follow_redirects` defaults to `False` globally; can be enabled per-request or via AppConfig but cannot widen security boundaries

### Redirect Policy (General)
- `follow_redirects` defaults to `False` (fail-closed)
- Maximum 3 redirects by default (`MAX_REDIRECTS`), upper bound 10 (`MAX_REDIRECTS_UPPER_BOUND`)
- Each redirect hop validated against scope and permitted schemes
- Explicit `follow_redirects` parameter can narrow but never widen AppConfig setting
- Multiple Location headers → reject
- Control characters in Location → reject
- HTTPS → HTTP downgrade → reject

## Data Contracts

The system uses JSON-based contracts between stages:

1. **asset_list.json**: Asset inventory from discovery stage
2. **findings.json**: Security findings from scanning stage
3. **attack_chains.json**: Correlated attack paths (pending implementation)

## Code Patterns

### Dataclass Validation
- `Asset` dataclass with defaults and comprehensive validation
- `Finding` dataclass with evidence validation, prohibited keys, max string length
- `AppConfig` dataclass with fail-closed validation on mutation

### Atomic Writes
- `save_assets()` uses tempfile+os.replace() for atomic writes
- `save_findings()` implements atomic save pattern

### Dynamic Check Invocation
- Scanner checks registered dynamically in `scanner.py`
- Each check implements specific logic in separate files

### Scope Enforcement
- `ScopeManager` class handles domain/IP scope validation
- `AppConfig` class manages authorization state with validation on mutation
- `is_authorized()` and `is_in_scope()` methods provide scope checks

## Test Strategy

- **Zero Mocks Policy**: All tests use genuine network operations and real servers
- **Integration Tests**: Use real HTTP servers with valid/invalid TLS certificates
- **Real Certificate Handling**: Tests validate TLS verification failures, hostname mismatches, and expired certificates
- **Real Network Conditions**: Tests simulate connection refusals, timeouts, and oversized responses
- **Provider Authorization Tests**: 26 tests covering provider-mode isolation, DNS isolation, redirect restrictions, and scope separation (26 passed in latest run)

## Current Implementation Status

### Completed
- Stage 1: Asset Discovery (fully implemented)
- Stage 2: Misconfiguration Scanner (fully implemented with 5 checks)
- Configuration system with fail-closed defaults
- Security enforcement throughout HTTP operations
- Provider authorization separation (`authorized_provider_domains`)
- Provider-mode DNS/IP isolation (rejects loopback/private even when local-lab enabled)
- Provider-mode same-host redirect restriction (code-enforced)
- Redirect policy cannot be widened beyond AppConfig

### Not Implemented
- Stage 3: Attack-Chain Correlation (correlation engine needs implementation, rules file empty)
- Stage 4: Reporting (reporting component needs implementation)
- Correlation rules in `rules/correlation_rules.json`
- Correlation engine in `backend/correlation/`
- Reporting component in `backend/reporting/`
- End-to-end integration testing

## Key Architectural Observations

1. **Security Backbone**: The scope enforcement mechanism is the central security component
2. **HTTP Utility**: `safe_request` in `backend/utils/http.py` is the primary security enforcement point
3. **Validation Rigor**: Comprehensive dataclass validation prevents invalid state
4. **Non-Destructive Operations**: All checks are safe and non-exploitative by design
5. **Modular Design**: Each stage is independently implementable with clear JSON contracts
6. **Test Coverage**: 155 tests collected (149 passed, 6 skipped), comprehensive integration tests verify actual network behavior without mocks

## Next Steps

1. Implement correlation rules in `rules/correlation_rules.json`
2. Develop attack-chain correlation engine in `backend/correlation/`
3. Build reporting component in `backend/reporting/`
4. Conduct end-to-end integration testing
5. Expand test coverage for all stages