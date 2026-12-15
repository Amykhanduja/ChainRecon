# ChainRecon Stage 3 Correlation Rules — READ-ONLY Audit Report

**Date:** 2026-12-13
**Status:** Complete — No code modifications made

---

## Executive Summary

This audit inspects all Stage 2 finding types, their evidence structures, and the correlation engine to identify **genuinely useful** additional correlation rules.

**Key Finding:** Only **one** new correlation rule is genuinely justified by the evidence: **`GIT_AND_DIRECTORY_LISTING`** (CRITICAL/HIGH) — exposed `.git` directory combined with directory listing on the same asset enables full repository enumeration and source code disclosure.

All other combinations either:
- Lack sufficient evidence linkage (weak/vague indicators)
- Produce only generic hardening advice (no attack-chain insight)
- Have unacceptable false-positive risk
- Duplicate the existing `ENV_AND_GIT_EXPOSURE` rule

---

## 1. Complete Inventory of Stage 2 Findings

| Finding Type | Severity | Confidence | Trigger Path(s) | Key Evidence Fields |
|-------------|----------|------------|-----------------|---------------------|
| `EXPOSED_ENV` | CRITICAL / HIGH | HIGH | `/.env` | `path`, `status_code` (200), `content_type` (non-HTML) |
| `EXPOSED_GIT` | HIGH / HIGH | HIGH | `/.git/HEAD` | `path`, `status_code` (200), `response_indicator` (`ref:` or `refs/heads/`) |
| `MISSING_SECURITY_HEADER` | MEDIUM / HIGH | HIGH | `/` (HEAD then GET) | `missing_headers` (list: `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`) |
| `DIRECTORY_LISTING` | MEDIUM / HIGH | HIGH | `/`, `/config/`, `/docs/`, `/uploads/`, `/static/` | `path`, `status_code` (200), `directory_listing_detected: true` |
| `VERBOSE_ERROR` | LOW / MEDIUM | LOW–MEDIUM | `/`, `/.this_should_404_test` | `path`, `status_code`, `indicator` (traceback/stack trace/fatal error/path disclosure) |

### Evidence Constraints (from `models.py`)
- **Prohibited keys:** `secrets`, `cookies`, `full_response_body`, `full_request_body`, `authorization`, `password`, `token`, `api_key`, `private_key`, `jwt`, `session`, `credit_card`, `ssn`
- **Max string length:** 2048 chars
- **Must be JSON-serializable**

---

## 2. Correlation Engine Capabilities (from `engine.py`)

| Capability | Supported? | Notes |
|------------|------------|-------|
| Per-asset grouping | ✅ | Only `per_asset` allowed (cross_asset rejected) |
| Required finding types (AND logic) | ✅ | All types in `required_finding_types` must be present |
| Minimum finding count | ✅ | `min_finding_count` (default 2) |
| Evidence key aggregation | ✅ | Collects specified keys from matching findings |
| Finding-level provenance (`finding_evidence`) | ✅ | Added in recent changes — preserves per-finding evidence with `finding_id`, `type`, `url`, `evidence` |
| Deterministic correlation IDs | ✅ | SHA-256 of `rule_id|asset|sorted_finding_ids` |
| Template formatting | ✅ | `{asset}` placeholder in title/description/recommendation |

---

## 3. All Finding Combinations Analyzed (10 pairs + 10 triples + 5 quads + 1 quint)

### 3.1 Pairwise Combinations (10)

| # | Combination | Security Relationship | Evidence Proves Link? | Meaningful Insight? | False Positive Risk | Engine Support | Verdict |
|---|-------------|----------------------|----------------------|---------------------|---------------------|----------------|---------|
| 1 | **EXPOSED_ENV + EXPOSED_GIT** | Full config + source exposure | ✅ Both confirmed accessible via HTTP | ✅ Attack chain: secrets + history = total compromise | LOW | ✅ Full | **EXISTING RULE** |
| 2 | **EXPOSED_GIT + DIRECTORY_LISTING** | Git repo + directory listing = full repo enumeration via `/.git/objects/`, `/.git/refs/` | ✅ Both HTTP-accessible on same asset; listing enables crawling `/.git/` | ✅ **Critical**: Directory listing on `/.git/` allows full repo download without Git client | LOW | ✅ Full | **RECOMMENDED NEW RULE** |
| 3 | EXPOSED_ENV + DIRECTORY_LISTING | Config file + listing of parent dir | ⚠️ Listing may be on different path (`/config/` vs `/.env`) | ⚠️ Only shows `.env` is in a listable directory — no new attack vector | MEDIUM | ✅ Full | REJECTED |
| 4 | EXPOSED_GIT + MISSING_SECURITY_HEADER | Git exposure + missing headers | ❌ No causal link; independent issues | ❌ Generic "hardening" advice only | HIGH | ✅ Full | REJECTED |
| 5 | EXPOSED_GIT + VERBOSE_ERROR | Git exposure + error disclosure | ❌ No causal link; different attack surfaces | ❌ Generic "hardening" advice only | HIGH | ✅ Full | REJECTED |
| 6 | EXPOSED_ENV + MISSING_SECURITY_HEADER | Config exposure + missing headers | ❌ No causal link | ❌ Generic "hardening" advice only | HIGH | ✅ Full | REJECTED |
| 7 | EXPOSED_ENV + VERBOSE_ERROR | Config exposure + error disclosure | ❌ No causal link | ❌ Generic "hardening" advice only | HIGH | ✅ Full | REJECTED |
| 8 | DIRECTORY_LISTING + MISSING_SECURITY_HEADER | Listing + missing headers | ❌ No causal link | ❌ Generic "hardening" advice only | HIGH | ✅ Full | REJECTED |
| 9 | DIRECTORY_LISTING + VERBOSE_ERROR | Listing + error disclosure | ❌ No causal link | ❌ Generic "hardening" advice only | HIGH | ✅ Full | REJECTED |
| 10 | MISSING_SECURITY_HEADER + VERBOSE_ERROR | Missing headers + error disclosure | ❌ No causal link | ❌ Generic "hardening" advice only | HIGH | ✅ Full | REJECTED |

### 3.2 Triple Combinations (10) — All Rejected

| Combination | Reason |
|-------------|--------|
| EXPOSED_ENV + EXPOSED_GIT + DIRECTORY_LISTING | Adds no insight beyond pair #2; directory listing on `/.git/` is the key, not generic listing |
| EXPOSED_ENV + EXPOSED_GIT + MISSING_SECURITY_HEADER | Missing headers add no attack-chain value |
| EXPOSED_ENV + EXPOSED_GIT + VERBOSE_ERROR | Verbose errors add no attack-chain value |
| EXPOSED_GIT + DIRECTORY_LISTING + MISSING_SECURITY_HEADER | Missing headers irrelevant to repo enumeration |
| EXPOSED_GIT + DIRECTORY_LISTING + VERBOSE_ERROR | Verbose errors irrelevant to repo enumeration |
| EXPOSED_ENV + DIRECTORY_LISTING + MISSING_SECURITY_HEADER | No causal chain |
| EXPOSED_ENV + DIRECTORY_LISTING + VERBOSE_ERROR | No causal chain |
| EXPOSED_GIT + MISSING_SECURITY_HEADER + VERBOSE_ERROR | No causal chain |
| EXPOSED_ENV + MISSING_SECURITY_HEADER + VERBOSE_ERROR | No causal chain |
| DIRECTORY_LISTING + MISSING_SECURITY_HEADER + VERBOSE_ERROR | No causal chain |

### 3.3 Quad/Quint Combinations — All Rejected
Same reasoning: no additional attack-chain insight beyond the pair.

---

## 4. Detailed Justification for Recommended Rule: `GIT_AND_DIRECTORY_LISTING`

### Attack Chain
1. Scanner detects `EXPOSED_GIT` → `/.git/HEAD` returns HTTP 200 with `ref:` indicator
2. Scanner detects `DIRECTORY_LISTING` on **any path** on the same asset (including potentially `/.git/` or parent)
3. **Critical insight**: If directory listing is enabled on `/.git/` (or a parent that exposes `/.git/`), an attacker can:
   - Crawl `/.git/objects/` to download all objects
   - Crawl `/.git/refs/heads/` to enumerate branches
   - Reconstruct full repository **without Git client** using standard HTTP requests
   - Access source code, history, and any committed secrets

### Why This Is Distinct from `ENV_AND_GIT_EXPOSURE`
| Aspect | `ENV_AND_GIT_EXPOSURE` | `GIT_AND_DIRECTORY_LISTING` |
|--------|------------------------|----------------------------|
| **Core Risk** | Secrets in `.env` + Git history | **Full repository enumeration via HTTP** |
| **Attacker Action** | Download `.env`, clone `.git/` | Crawl `/.git/objects/`, `/.git/refs/` via directory index |
| **Tooling Needed** | `git clone` or manual download | **Web browser / curl / wget only** |
| **Evidence Link** | Both files accessible | Git accessible + **listing enables crawling** |

### Evidence Sufficiency
- `EXPOSED_GIT` evidence: `response_indicator` confirms valid Git repo (`ref:` or `refs/heads/`)
- `DIRECTORY_LISTING` evidence: `directory_listing_detected: true` + `path` + `status_code: 200`
- **Gap**: Current scanner does not confirm listing is *on* `/.git/` specifically — it checks `/`, `/config/`, `/docs/`, `/uploads/`, `/static/`
- **Mitigation**: Rule description must state "directory listing on the same asset **may enable** repository enumeration" (not "confirmed on `/.git/`")

### False Positive Risk: LOW
- Both findings are HIGH confidence, HTTP-verified
- Directory listing on *any* path on same asset indicates server misconfiguration consistent with `/.git/` exposure
- Even if listing not directly on `/.git/`, parent directory listing often exposes `/.git/`

### Engine Support: ✅ FULL
- `required_finding_types`: `["EXPOSED_GIT", "DIRECTORY_LISTING"]`
- `min_finding_count`: 2
- `asset_grouping`: `"per_asset"`
- `evidence_keys`: `["path", "status_code", "response_indicator", "directory_listing_detected"]`

---

## 5. Rejected Combinations — Detailed Reasons

### 5.1 `EXPOSED_ENV + DIRECTORY_LISTING`
- **Evidence gap**: `DIRECTORY_LISTING` checks `/config/`, `/docs/`, `/uploads/`, `/static/` — NOT `/.env` parent
- `.env` is typically at root; listing at `/config/` doesn't prove `.env` is listable
- **Insight**: Only "config file in listable directory" — generic, no attack chain
- **Verdict**: REJECTED — insufficient evidence linkage

### 5.2 Any Combination with `MISSING_SECURITY_HEADER`
- **Finding nature**: Defense-in-depth issue, not direct exposure
- **No causal link** to any exposure finding
- **Correlation output**: "Fix headers AND fix X" — generic hardening, not attack chain
- **Verdict**: REJECTED — no security relationship

### 5.3 Any Combination with `VERBOSE_ERROR`
- **Finding nature**: LOW/MEDIUM confidence, path-based trigger (`/.this_should_404_test`)
- **Indicator**: Generic strings ("traceback", "stack trace", "fatal error", "/var/www/", "/usr/src/")
- **No causal link** to any exposure finding
- **High false positive rate** (framework debug pages, custom error handlers)
- **Verdict**: REJECTED — weak evidence, no attack chain

---

## 6. Missing Scanner Capabilities for Stronger Correlations

| Capability | Current State | Impact on Correlations |
|------------|---------------|------------------------|
| **Directory listing on `/.git/` path** | Not checked (only `/`, `/config/`, `/docs/`, `/uploads/`, `/static/`) | Cannot confirm `/.git/` is directly listable — rule must use "may enable" language |
| **Git repo cloning/downloading** | Only checks `/.git/HEAD` | Cannot verify repo is actually cloneable or enumerate branches |
| **`.env` secret validation** | Only checks for `=` + patterns (DB_, APP_, SECRET_) | Cannot confirm actual secrets present — rule uses "may contain" |
| **Error page fingerprinting** | Generic string matching | Cannot link errors to specific frameworks/versions for exploit chaining |
| **Cross-asset correlation** | Engine rejects `cross_asset` grouping | Cannot correlate findings across subdomains/related assets |

---

## 7. Recommended Next Rule — Exact Specification

### Rule Definition (for `rules/correlation_rules.json`)

```json
{
  "rule_id": "GIT_AND_DIRECTORY_LISTING",
  "name": "Git Repository Exposure with Directory Listing",
  "description": "An exposed .git directory and a directory listing are both present on the same asset. The .git directory was confirmed accessible (HTTP 200) with a valid Git reference indicator. Directory listing on the same asset may enable full repository enumeration via HTTP (crawling /.git/objects/, /.git/refs/) without a Git client. The scanner has not verified that directory listing is enabled specifically on the /.git/ path, nor has it cloned the repository. Actual repository contents and impact have not been verified.",
  "severity": "CRITICAL",
  "confidence": "HIGH",
  "title_template": "Git Repository Exposure with Directory Listing on {asset}",
  "description_template": "The asset {asset} exposes a .git directory (confirmed via HTTP 200 with Git reference indicator) and has directory listing enabled on at least one path. Directory listing may allow an attacker to enumerate and download the full Git repository via HTTP by crawling /.git/objects/ and /.git/refs/ without requiring a Git client. The scanner has not verified that directory listing is enabled specifically on the /.git/ path, nor has it cloned the repository. Actual repository contents and impact have not been verified.",
  "recommendation_template": "Remove .git directory from web-accessible paths. Disable directory listing globally in the web server configuration. Review access logs for potential repository enumeration. Rotate any secrets that may have been committed to the repository. Configure the web server to deny access to hidden files and version control directories.",
  "required_finding_types": ["EXPOSED_GIT", "DIRECTORY_LISTING"],
  "min_finding_count": 2,
  "asset_grouping": "per_asset",
  "evidence_keys": ["path", "status_code", "response_indicator", "directory_listing_detected"]
}
```

### Files to Modify (Exactly One)

| File | Change |
|------|--------|
| `rules/correlation_rules.json` | Add the above rule object to the `rules` array |

**No other files require modification.** The correlation engine (`engine.py`) already supports all required capabilities.

---

## 8. Validation Checklist for Implementation

- [ ] Add rule to `rules/correlation_rules.json` (append to `rules` array)
- [ ] Run `python -m pytest tests/correlation/test_correlation.py -v` — all tests should pass
- [ ] Verify rule loads via `load_correlation_rules()` (falls back to built-ins if invalid)
- [ ] Confirm correlation ID format: `C-GIT_AND_DIRECTORY_LISTING-{asset}-{digest}`
- [ ] Verify `finding_evidence` includes both finding types with full provenance
- [ ] Check templates format correctly with `{asset}` placeholder

---

## 9. Conclusion

**Only one genuinely useful correlation rule remains:** `GIT_AND_DIRECTORY_LISTING`.

All other combinations:
- Lack evidence proving a security relationship
- Produce only generic hardening recommendations
- Have high false-positive risk
- Duplicate existing rule logic

The recommended rule leverages a real attack chain (HTTP-based Git repo enumeration via directory listing) that is distinct from the existing `ENV_AND_GIT_EXPOSURE` rule (secrets + history). It is fully supported by the current engine and evidence structures.

**No other rules should be added at this time.** Future rules should wait for:
1. Scanner enhancement: directory listing check on `/.git/` path
2. Scanner enhancement: actual Git repo cloning verification
3. Scanner enhancement: secret validation in exposed `.env` files
4. Engine enhancement: `cross_asset` grouping support