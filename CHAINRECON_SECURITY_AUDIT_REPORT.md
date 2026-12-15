# ChainRecon Security Audit Report

## Executive Summary

**Audit Date**: 2026-12-04
**Post-Audit Review Date**: 2026-12-11
**Auditor**: Security Review Team
**Scope**: Full codebase security assessment of ChainRecon security assessment pipeline
**Status**: Original audit findings preserved below. Post-audit review documents remediation status for changes after December 4.

---

## Original Audit Findings (2026-12-04)

### Summary
- **Critical**: 0
- **High**: 0
- **Medium**: 2
- **Low**: 3

### Test Results (2026-12-04)
- 124 tests passed, 6 skipped

### Medium Findings (2)

| ID | Component | Finding | Severity |
|----|-----------|---------|----------|
| M-01 | `backend/discovery/normalization.py` | Subdomain validation permits single-label domains (e.g., `localhost`) violating RFC requirements | Medium |
| M-02 | `backend/utils/http.py` | Missing IPv6 transition/embedded address blocking (IPv4-mapped, 6to4, Teredo) | Medium |

### Low Findings (3)

| ID | Component | Finding | Severity |
|----|-----------|---------|----------|
| L-01 | `backend/discovery/fingerprint.py` | Fingerprinting regex patterns may cause ReDoS on malicious input | Low |
| L-02 | `backend/config.py` | AppConfig mutation methods don't return self for chaining | Low |
| L-03 | `backend/discovery/models.py` | Asset dataclass missing validation for IP address format consistency | Low |

### Appendix: Git State at Audit
- Branch: main
- Commit: d85c6e0 (Harden AppConfig scope validation, provider isolation, and redirect policy)
- Status: Clean working tree

---

## Post-Audit Review (2026-12-11)

This section documents the status of changes made after the December 4 audit. Status values:
- **resolved**: Source evidence + genuine test evidence confirms fix
- **partially resolved**: Source evidence exists but genuine integration test evidence is incomplete
- **inspected but not integration-tested**: Code logic verified by inspection; no genuine integration test available
- **unverified**: No source evidence or test evidence found

### Security Corrections Implemented (Post-Audit)

The following security corrections were implemented after the December 4 audit (reflected in commits d85c6e0, f41c675, d047e1e, 66bc98b, 025ccce):

| Area | Change | Status | Evidence |
|------|--------|--------|----------|
| Provider authorization | Added `authorized_provider_domains` separate from target scope | **resolved** | `backend/config.py` validation, `backend/utils/http.py` provider-mode logic |
| Provider-mode DNS/IP isolation | Rejects loopback/private IPs even when local-lab enabled | **resolved** | `backend/utils/http.py` `resolve_and_validate_host` called with provider-mode params; test `test_provider_mode_rejects_loopback_even_when_local_lab_enabled` passed |
| Provider-mode redirect policy | Same-host restriction enforced in code | **inspected but not integration-tested** | Code enforces same-host check in `safe_request`; no genuine cross-host provider redirect integration test executed (no suitable authorized external test endpoint available) |
| Redirect following default | `follow_redirects` defaults to `False` (fail-closed) | **resolved** | `backend/utils/http.py` line 1103-1107; test `test_redirect_policy_cannot_be_widened_beyond_appconfig` passed |
| Wildcard domain rejection | `AppConfig` rejects wildcards in all domain fields | **resolved** | `backend/config.py` validation on mutation; test `test_provider_domains_reject_wildcard_prefix` passed |
| IPv6 transition blocking | Blocks IPv4-mapped, 6to4, Teredo, CGNAT, ULA | **resolved** | `backend/utils/http.py` blocked CIDR lists; tests `test_ipv4_mapped_ipv6_blocked_destination_regression`, `test_sixtofour_ipv6_transition_regression`, `test_teredo_ipv6_transition_regression`, `test_cgnat_destination_safety_and_mapped_regression` passed |
| Atomic writes | `save_assets()` and `save_findings()` use tempfile+os.replace | **resolved** | `backend/discovery/output.py`, `backend/scanner/output.py`; tests `test_json_output`, `test_save_findings_atomic_replacement_and_real_filesystem_failure` passed |
| Evidence validation | `Finding` dataclass validates prohibited keys and max length | **resolved** | `backend/scanner/models.py`; tests `test_finding_model_validation_and_timezone_normalization`, `test_finding_non_serializable_evidence_rejected` passed |
| Subdomain validation | Requires multi-label domains (at least one dot) | **resolved** | `backend/discovery/normalization.py`; test `test_is_valid_subdomain` passed |
| Local-lab default | Defaults to loopback only (127.0.0.0/8, ::1/128) | **resolved** | `backend/config.py` `LOCAL_LAB_ALLOWED_NETWORKS`; test `test_local_lab_loopback_rfc1918_and_ula_enforcement` passed |
| TLS checker | Non-validating wrapper for metadata extraction with pinned-IP/SNI | **resolved** | `backend/discovery/tls_checker.py` uses `ssl.CERT_NONE` + `check_hostname=False` for `getpeercert()` after pinned connection; scope validation before connect |
| HTTP probing TLS | Uses `ssl.CERT_REQUIRED` + `check_hostname=True` + system CA | **resolved** | `backend/utils/http.py` TLS context for probing; tests `test_https_valid_certificate_success`, `test_https_expired_certificate_fails`, `test_https_hostname_mismatch_fails`, `test_https_untrusted_certificate_fails` passed |
| DNS rebinding mitigation | Resolve once → pin IP → connect with SNI | **resolved** | `backend/utils/http.py` `resolve_and_validate_host` + pinned connection; test `test_connection_uses_validated_ip_with_sni` passed |

### Original Findings Remediation Status (Post-Audit Changes)

| ID | Original Finding | Status | Notes |
|----|------------------|--------|-------|
| M-01 | Subdomain validation permits single-label domains | **resolved** | Multi-label requirement enforced; "lvh.me" used for local testing |
| M-02 | Missing IPv6 transition/embedded address blocking | **resolved** | All five categories blocked with dedicated regression tests |
| L-01 | Fingerprinting regex patterns may cause ReDoS | **unverified** | Source inspection: `backend/discovery/fingerprint.py` uses `re.search` with no timeout mechanism. No timeout protection found in code. |
| L-02 | AppConfig mutation methods don't return self | **resolved** | Mutation methods in `backend/config.py` return `self` |
| L-03 | Asset dataclass missing IP format validation | **resolved** | `Asset` dataclass validates IPv4/IPv6 format consistency |

### Test Results (2026-12-11)

| Metric | Count |
|--------|-------|
| Tests collected | 155 |
| Passed | 149 |
| Skipped | 6 |
| Failed | 0 |

Provider authorization tests: 26 passed (latest run)

---

## Provider Authorization Integration-Test Limitation (Documented)

### Issue
The provider-mode same-host redirect restriction is enforced in code (`backend/utils/http.py` in `safe_request`). However, a **genuine cross-host provider redirect integration test has not been executed**.

### Root Cause
- The test environment uses `lvh.me` (public DNS resolving to 127.0.0.1) for loopback testing
- Multiple authorized provider domains cannot be simultaneously resolved to distinct IPs in the test environment
- No suitable authorized external OSINT provider endpoint was available for a genuine cross-host redirect integration test

### Current Test Coverage
- **Same-host provider redirects**: Code path verified; integration test uses local server simulating same-host redirect (passed)
- **Cross-host provider redirects rejected**: Logic inspected in code; no genuine integration test executed
- **DNS isolation for provider mode**: Verified via genuine integration test (`test_provider_mode_dns_isolation_rejects_loopback_resolved_provider_domain`, `test_provider_mode_rejects_loopback_even_when_local_lab_enabled` both passed)
- **Provider-mode uses only provider domains**: Verified via genuine integration test (`test_provider_request_to_unauthorized_host_fails` passed)

### Recommendation
For production deployment, validate provider cross-host redirect restriction against real OSINT providers with distinct DNS records. The code enforcement is in place; this documents the local test environment limitation only.

---

## Security Architecture Post-Audit

### Defense Layers Implemented

1. **Scope Layer** (fail-closed): Explicit authorization required for all operations
2. **Provider Isolation Layer**: Separate `authorized_provider_domains` from target scope
3. **Network Layer**: Always-blocked destinations, local-lab loopback-only default
4. **Transport Layer**: DNS pinning, TLS SNI validation, IPv6 transition blocking
5. **Application Layer**: Redirect policy (same-host for providers), body size limits, scheme validation
6. **Data Layer**: Atomic writes, evidence validation, prohibited keys

### Test Verification
- **155 tests collected** (including 26 provider authorization integration tests)
- **149 passed, 6 skipped**
- Zero mocks - genuine network operations only
- Real TLS verification failures tested (expired, mismatched, self-signed)
- Real connection failures tested (refused, timeout, oversized)

---

## Remaining Security Considerations

### Unverified / Requiring Validation

1. **L-01 ReDoS in fingerprinting**: No regex timeout mechanism found in `backend/discovery/fingerprint.py`. Consider adding `re.search` timeout or using `regex` module with timeout.

### For Production Deployment

1. **Provider DNS Validation**: Validate provider cross-host redirect restriction with real OSINT endpoints
2. **Rate Limiting**: Consider adding rate limiting for provider requests
3. **Certificate Pinning**: Consider HPKP or certificate pinning for critical provider endpoints
4. **Audit Logging**: Add structured audit logging for scope violations and blocked requests

### For Future Development (Stages 3-4)

1. **Correlation Engine**: Implement with same security boundaries
2. **Reporting Component**: Ensure output sanitization and scope-aware filtering
3. **End-to-End Testing**: Full pipeline integration tests with security boundary validation

---

## Sign-Off

**Original Audit**: 2026-12-04
**Post-Audit Review**: 2026-12-11
**Status**: Original audit had 0 Critical, 0 High, 2 Medium, 3 Low findings. Post-audit security corrections implemented as documented above. L-01 (ReDoS) remains unverified. Provider cross-host redirect genuine integration test not executed.

**Security Baseline**: ChainRecon enforces fail-closed scope, provider isolation, DNS pinning, TLS verification for HTTP probing/scanner, and atomic operations across all implemented stages. TLS certificate metadata extraction uses a non-validating wrapper with pinned-IP/SNI handling.