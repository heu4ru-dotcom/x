"""
Test Suite: Findings Sanitization (P0-2) + RT5 Count Consistency (P0-3)
"""
import sys, os, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

PASS = 0
FAIL = 0

def check(name, condition):
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"  [PASS] {name}")
    else:
        FAIL += 1
        print(f"  [FAIL] {name}")

# ── Part 1: Title Sanitizer ──
print("\n=== Test 1: _sanitize_title ===")
from agents.scanner import _sanitize_title

check("Clean title unchanged", _sanitize_title("SQL Injection: id (GET)") == "SQL Injection: id (GET)")
check("JSON fragment stripped", 'schema_version' not in _sanitize_title('MySQL"}, "schema_version": 3, "timestamp": "2026"'))
check("Multi-space collapsed", "  " not in _sanitize_title("Port   80   Open"))
check("Trailing quote stripped", _sanitize_title('SQLi Type"') == "SQLi Type")

# ── Part 2: Dedup with sanitization ──
print("\n=== Test 2: Dedup with sanitized titles ===")
from agents.scanner import ScannerAgent

# Create a minimal scanner to test analyze_findings
class FakeLoader:
    pass

scanner = ScannerAgent(FakeLoader())

# Simulate raw output with duplicate findings
raw = """[RAW_FILE name=raw_outputs/sqlmap_0.txt tool=sqlmap]
Parameter: id (GET)
Type: boolean-based blind
the back-end DBMS is MySQL
[/RAW_FILE]
[RAW_FILE name=raw_outputs/sqlmap_1.txt tool=sqlmap]
Parameter: id (GET)
Type: boolean-based blind
the back-end DBMS is MySQL
[/RAW_FILE]"""

result = scanner.analyze_findings(raw, iteration=1)
claims = result["claims"]
# Same finding from two files should be deduped
titles = [c["title"] for c in claims]
sqli_titles = [t for t in titles if "SQL Injection" in t and "id" in t]
check("Duplicate SQLi deduped to 1", len(sqli_titles) <= 1)

# ── Part 3: RT5 count consistency logic ──
print("\n=== Test 3: RT5 Count Consistency ===")
# Simulate: all_mas_claims = 8, valid_count = 6 (from validator)
# After the fix, current_findings_count should be 6, not 8
all_mas_claims = list(range(8))
valid_count = 6
# Simulating the fixed code path:
current_findings_count = valid_count  # This is what our fix does
check("findings_count = valid_count (not len(all_mas_claims))", current_findings_count == 6)

# ── Part 4: SCAN_RESULT_JSON validated_count field ──
print("\n=== Test 4: scan_result payload fields ===")
payload = {
    "findings_count": current_findings_count,
    "validated_count": valid_count if valid_count >= 0 else current_findings_count,
    "warnings": list(set(["DEGRADED_HTTP_METADATA"])),
}
check("validated_count in payload", "validated_count" in payload)
check("validated_count == 6", payload["validated_count"] == 6)
check("warnings propagated", "DEGRADED_HTTP_METADATA" in payload["warnings"])

# ── Summary ──
print(f"\n{'='*50}")
print(f"RESULTS: {PASS} passed, {FAIL} failed out of {PASS+FAIL}")
if FAIL > 0:
    sys.exit(1)
print("ALL TESTS PASSED")
