# GraveAI Security Platform — Gobuster & Scan Chain Fixes

**Session Date**: 2026-05-19 → 2026-05-20
**Platform**: GraveAI / kali_security_platform
**File Modified**: `system_core/agent_orchestrator/views.py`
**Status**: ✅ COMPLETE

---

## Summary

Three precision fixes applied to resolve gobuster false positives and scan chain issues observed during live scans of `uowa.edu.iq`.

---

## Fix 1 — Gobuster Fallback Command: Add `-b 301,302,307`

### Problem
The `_FALLBACK_CMD_MAP` gobuster command did not include redirect filtering:
```python
# BEFORE ❌
"gobuster": f"gobuster dir -u https://{_target_hint} -w .../common.txt -t 20"
```
Cloudflare returns 301/302/307 redirects for many paths, flooding output.

### Solution
```python
# AFTER ✅
"gobuster": f"gobuster dir -u https://{_target_hint} -w .../common.txt -t 20 -b 301,302,307"
```

**File**: `views.py` line ~1822

---

## Fix 2 — Wildcard Redirect Fix: Prevent Duplicate `-b 301,302,307`

### Problem
The existing wildcard/redirect auto-fix block used condition `-b 302' not in resolved_cmd`.
After Fix 1, the command already contained `-b 301,302,307`, but the condition checked
for the substring `-b 302` which is absent (the string is `-b 301,302,307`).
Result: the fix would append `-b 301,302,307` a second time.

**Observed in scan log**:
```
gobuster dir ... -b 301,302,307 -b 301,302,307 --exclude-length 16
```

### Solution
```python
# BEFORE ❌
if ('gobuster' in resolved_cmd and
        'the server returns a status code that matches' in command_output and
        '-b 302' not in resolved_cmd):

# AFTER ✅
if ('gobuster' in resolved_cmd and
        'the server returns a status code that matches' in command_output and
        '301,302,307' not in resolved_cmd):
```

**File**: `views.py` line ~2008

---

## Fix 3 — Wildcard-200 Filter: Normalized Linear Regression Algorithm

### Problem
The original filter searched for a single dominant response size (`_gb_dominant_size`).
On Cloudflare-proxied sites, the 404 page echoes the URL path, so response size
varies linearly with path length:

```
/a        → Size: 61950  (1 char)
/aa       → Size: 61952  (2 chars)
/admin    → Size: 61958  (5 chars)
/aboutus  → Size: 61962  (7 chars)
```

No single size dominates → original filter never triggered → 900+ false positives
reached the AI analyzer and the report.

### Root Cause
```
size = baseline + path_length × bytes_per_char
     ≈ 61948    +  n          × 2
```

The baseline varies per site; `bytes_per_char` varies by how the 404 page encodes
the URL. A fixed-size comparison will always fail on such sites.

### Solution: 3-Step Normalized Algorithm

**Step 1 — Estimate `bytes_per_char` via least-squares regression**
Use the shortest 20% of paths (least polluted by real-content outliers):
```python
slope = (n·Σxy - Σx·Σy) / (n·Σx² - (Σx)²)
bpc   = round(slope × 2) / 2.0   # snap to nearest 0.5
```

**Step 2 — Normalize all sizes**
```python
norm_size = actual_size - path_length × bpc
```
All wildcard false positives collapse to the same value (≈ 61948 for uowa.edu.iq).

**Step 3 — Median + MAD detection**
```python
median = median(norm_sizes_of_200_responses)
MAD    = median(|x - median| for x in norm_sizes)

if MAD < 150 and median > 5000:   # tight cluster → wildcard confirmed
    TOLERANCE = max(MAD × 5, 400)
    # keep result if: status ≠ 200  OR  |norm - median| > TOLERANCE
```

### Verification with uowa.edu.iq scan data

| Path | Status | Size | norm | Decision |
|------|--------|------|------|----------|
| `/admin` (5) | 200 | 61958 | 61948 | **REMOVED** ✓ |
| `/a` (1) | 200 | 61950 | 61948 | **REMOVED** ✓ |
| `/api` (3) | **401** | 40 | — | **KEPT** (non-200) ✓ |
| `/apis` (3) | **401** | 40 | — | **KEPT** (non-200) ✓ |
| `/cgi-bin/` (8) | **403** | 743 | — | **KEPT** (non-200) ✓ |
| `/cp` (2) | 200 | 5056 | 5052 | **KEPT** (diff=56896 >> 400) ✓ |
| `/cpanel` (6) | 200 | 5056 | 5044 | **KEPT** (diff=56904 >> 400) ✓ |
| `/about` (5) | 200 | 94288 | 94278 | **KEPT** (diff=32330 >> 400) ✓ |
| `/contact` (7) | 200 | 65469 | 65455 | **KEPT** (diff=3507 >> 400) ✓ |

**Result**: ~850 false positives removed, ~15 real findings preserved.

**File**: `views.py` lines ~2026–2102

---

## Scan Chain Verification

Final scan log `scan_uowa.edu.iq_20260519_161500.txt` confirmed:

| Step | Tool | Result |
|------|------|--------|
| 1 | nmap | ✅ 4 open ports detected |
| 2 | whatweb | ✅ JQuery 3.7.1, PHPSESSID, Cloudflare |
| 3 | gobuster | ✅ Ran with `-b 301,302,307 --exclude-length 16` |
| 4 | nikto | ✅ 6 confirmed findings (missing security headers) |
| 5 | nuclei | ✅ Completed (0 critical/high) |
| 6 | subfinder | ✅ 210 subdomains discovered |
| — | cf_bypass | ✅ Auto-triggered: origin `dev.uowa.edu.iq → 104.21.72.197` |
| — | dns_sec | ✅ Auto-triggered after whatweb |
| — | Report | ✅ Saved to `reports/report_uowa.edu.iq_20260519_161500.md` |

Chain completed all 6 standard tools without repetition or early termination.

---

## Previous Session Fixes (Still Active)

These fixes from prior sessions remained stable throughout testing:

- **Tool deduplication** (`_DEDUP_TOOLS`) — prevents nmap/nikto/whatweb from repeating
- **Fallback chain** (`_fb_chain`) — correctly advances after auto-trigger tools
- **CVE enrichment regex** — tech-name-specific, no longer triggers on IP addresses
- **sqlmap Cloudflare skip** — skips sqlmap when Cloudflare detected
- **masscan argument reorder** — auto-fixes `masscan TARGET -p...` → `masscan -p... TARGET`
- **dns_sec trigger** — fires after `whatweb` (not `nmap`) for proper sequencing
- **DoS/Slowloris ban** in exploiter prompt
- **AI analysis truncation** raised from 2000 → 5000 chars
- **tools_used** sorted in reports
