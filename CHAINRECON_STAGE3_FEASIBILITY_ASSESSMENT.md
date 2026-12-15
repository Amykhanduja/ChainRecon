# ChainRecon Stage 3: GIT_AND_DIRECTORY_LISTING Correlation Rule - Feasibility Assessment

## Executive Summary

**Verdict: NOT FEASIBLE WITH CURRENT STAGE 2 EVIDENCE** — The `GIT_AND_DIRECTORY_LISTING` correlation rule cannot be justified with existing Stage 2 checks because **neither check currently probes `/.git/` for directory listing**. This assessment identifies exactly what Stage 2 enhancements are needed, their security implications, and the implementation plan.

---

## 1. Current Evidence Gap Analysis

### 1.1 Directory Listing Check (`backend/scanner/checks/directory_listing.py:6`)
```python
PATHS = ["/", "/config/", "/docs/", "/uploads/", "/static/"]
```
**Critical Gap**: No `/.git/` or `/.git/*` paths are probed for directory listing.

### 1.2 Exposed Git Check (`backend/scanner/checks/exposed_git.py:8`)
```python
url = f"{protocol}://{asset_domain}/.git/HEAD"
```
**Critical Gap**: Only requests `/.git/HEAD` (single file), never checks if `/.git/` directory listing is enabled.

### 1.3 Integration Test Server (`tests/scanner/test_scanner.py:48-52`)
```python
elif self.path == "/.git/HEAD":
    self.send_response(200)
    self.send_header("Content-Type", "text/plain")
    self.end_headers()
    self.wfile.write(b"ref: refs/heads/main\n")
```
**Critical Gap**: Test server only serves `/.git/HEAD` — **no directory listing endpoint for `/.git/` exists in tests**.

### 1.4 Current Evidence Structures
| Check | Evidence Keys |
|-------|--------------|
| `DIRECTORY_LISTING` | `{"path": "/config/", "status_code": 200, "directory_listing_detected": true}` |
| `EXPOSED_GIT` | `{"path": "/.git/HEAD", "status_code": 200, "response_indicator": "ref:"}` |

**No shared evidence keys exist** between the two finding types that would enable correlation on `/.git/` directory listing.

---

## 2. Required Stage 2 Enhancements

### 2.1 Minimal Safe Enhancement: Add `/.git/` to Directory Listing Paths

**File**: `backend/scanner/checks/directory_listing.py`
```python
PATHS = ["/", "/config/", "/docs/", "/uploads/", "/static/", "/.git/"]
```

**Security Analysis**:
- ✅ **Scope enforcement**: `safe_request` already validates host against authorized scope
- ✅ **SSRF protection**: DNS resolution + IP validation blocks loopback/private/metadata IPs unless `allow_local_lab=True`
- ✅ **No redirect following**: `_NoRedirectHandler` prevents open redirect chains
- ✅ **Body size limit**: `max_body_size` bounds response reading
- ✅ **TLS verification**: Certificate chain + hostname verification enforced
- ✅ **Path is static**: No user input in path construction

**Risk**: Low — adds one additional GET request to a predictable path already authorized by scope.

### 2.2 Evidence Enhancement for Correlation

**File**: `backend/scanner/checks/directory_listing.py` (lines 27-28)
```python
evidence={
    "path": path,
    "status_code": 200,
    "directory_listing_detected": True,
    "listing_type": "git_directory" if path == "/.git/" else "web_directory",  # NEW
}
```

**File**: `backend/scanner/checks/exposed_git.py` (lines 22-23)
```python
evidence={
    "path": "/.git/HEAD",
    "status_code": 200,
    "response_indicator": "ref:",
    "git_dir_listing_checked": False,  # NEW — signals gap
}
```

**Correlation engine** would then match on:
- `DIRECTORY_LISTING` with `evidence.path == "/.git/"` AND `evidence.listing_type == "git_directory"`
- `EXPOSED_GIT` on same asset

### 2.3 Test Infrastructure Updates Required

**File**: `tests/scanner/test_scanner.py` — `_VulnerableTestHandler`
```python
elif self.path == "/.git/":
    self.send_response(200)
    self.send_header("Content-Type", "text/html")
    self.end_headers()
    self.wfile.write(b"<html><title>Index of /.git</title></html>")
```

**New test cases needed**:
- `test_git_directory_listing_detected` — verifies `/.git/` listing detection
- `test_git_and_directory_listing_correlation` — integration test for correlation rule

---

## 3. Correlation Rule Definition (Post-Enhancement)

### 3.1 Proposed Rule for `rules/correlation_rules.json`
```json
{
  "rule_id": "GIT_AND_DIRECTORY_LISTING",
  "name": "Exposed Git Repository with Directory Listing",
  "description": "An exposed .git directory (EXPOSED_GIT finding) combined with directory listing enabled on /.git/ (DIRECTORY_LISTING finding) allows attackers to enumerate and download the entire Git repository including commit history, source code, and secrets.",
  "severity": "CRITICAL",
  "confidence": "HIGH",
  "templates": {
    "title": "Exposed Git Repository with Directory Listing on {asset}",
    "description": "Both an exposed Git repository ({git_finding_id}) and directory listing on /.git/ ({listing_finding_id}) were detected on {asset}. This combination allows full repository enumeration and source code disclosure.",
    "recommendation": "Immediately remove the .git directory from the web root or deny all web access to it. Disable directory indexing globally."
  },
  "required_finding_types": ["EXPOSED_GIT", "DIRECTORY_LISTING"],
  "min_finding_count": 2,
  "asset_grouping": "per_asset",
  "evidence_keys": ["path", "listing_type"]
}
```

### 3.2 Correlation Engine Matching Logic (`backend/correlation/engine.py`)
The existing `correlate_findings` groups by asset (`asset_grouping: "per_asset"`). Additional logic needed:
```python
def _matches_git_and_directory_listing(rule, findings_by_type, asset):
    git_findings = findings_by_type.get("EXPOSED_GIT", [])
    listing_findings = [f for f in findings_by_type.get("DIRECTORY_LISTING", [])
                       if f.evidence.get("path") == "/.git/"
                       and f.evidence.get("listing_type") == "git_directory"]
    return len(git_findings) >= 1 and len(listing_findings) >= 1
```

---

## 4. Security Considerations & Constraints

### 4.1 Security Policy Compliance (Must Preserve)
| Constraint | Status |
|------------|--------|
| No file modifications in this assessment | ✅ READ-ONLY |
| No mocks/fabricated data | ✅ Real HTTP server tests only |
| No downloading Git objects | ✅ Only directory listing (HTML), not `git clone` |
| No changes to security policy | ✅ Uses existing `safe_request` |
| Preserve existing functionality | ✅ Additive only |
| Fail-closed scope enforcement | ✅ Inherited from `safe_request` |
| Provider isolation | ✅ Not applicable (target scan) |
| Redirect policy | ✅ No auto-follow (3xx returned) |

### 4.2 Attack Surface Impact
- **Additional request**: 1 GET per web asset to `/.git/`
- **No new dependencies**: Uses existing `safe_request`
- **No credential exposure**: No auth headers sent
- **Rate limiting**: Scanner already processes checks sequentially per asset

---

## 5. Implementation Plan (For Future Execution)

### Phase 1: Stage 2 Scanner Enhancements
| File | Change | Lines |
|------|--------|-------|
| `backend/scanner/checks/directory_listing.py` | Add `"/.git/"` to `PATHS` | 6 |
| `backend/scanner/checks/directory_listing.py` | Add `listing_type` to evidence | 27-28 |
| `backend/scanner/checks/exposed_git.py` | Add `git_dir_listing_checked` to evidence | 23 |

### Phase 2: Test Infrastructure
| File | Change |
|------|--------|
| `tests/scanner/test_scanner.py` | Add `/.git/` handler to `_VulnerableTestHandler` |
| `tests/scanner/test_scanner.py` | Add `test_git_directory_listing_detected` |
| `tests/scanner/test_scanner.py` | Add `test_git_and_directory_listing_correlation` |

### Phase 3: Correlation Rule
| File | Change |
|------|--------|
| `rules/correlation_rules.json` | Add `GIT_AND_DIRECTORY_LISTING` rule |
| `backend/correlation/engine.py` | Add matching logic for new rule (or extend `BUILTIN_RULES`) |

### Phase 4: Verification
- Run full test suite: `python -m pytest tests/ -v`
- Verify all 189+ tests pass
- Confirm new correlation fires in integration test

---

## 6. Why This Is the Minimal Viable Approach

### 6.1 Alternative: Enhance `exposed_git.py` to Also Check `/.git/`
**Rejected**: Would duplicate directory listing logic; `directory_listing.py` is the canonical check.

### 6.2 Alternative: Add New Check `check_git_directory_listing`
**Rejected**: Creates third finding type; correlation would need 3 finding types. Current 2-type approach is cleaner.

### 6.3 Alternative: Infer from `EXPOSED_GIT` Alone
**Rejected**: `/.git/HEAD` existing ≠ directory listing enabled. Many servers serve `/.git/HEAD` but block `/.git/` listing (correct configuration). Correlation requires **both** signals.

---

## 7. Conclusion

The `GIT_AND_DIRECTORY_LISTING` correlation rule is **high-value** (CRITICAL severity, enables full repo download) but **currently unsupported** by Stage 2 evidence.

**Minimal fix**: Add `"/.git/"` to `PATHS` in `directory_listing.py` + evidence enrichment + test server update. This is a **5-line change** across 3 files that:
- Uses existing hardened HTTP stack
- Adds no new attack surface
- Produces evidence the correlation engine can match
- Validated by real HTTP integration tests

**Recommendation**: Proceed with Phase 1-2 implementation when authorized. Do not add the correlation rule to `correlation_rules.json` until Stage 2 evidence exists.