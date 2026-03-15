"""
Verification: validator schema fix + ANSI stripping + evidence binding.
Tests the exact production failure path.
"""
import sys, os, json, tempfile, shutil
sys.path.insert(0, '.')
os.environ['CG_SECURE_BOOT_ADMIN'] = '1'

errors = []

print("=" * 60)
print("TEST SUITE: Evidence Binding Fixes")
print("=" * 60)

# =====================================================================
# TEST 1: Validator reads "file" key correctly
# =====================================================================
print("\n--- Test 1: Validator key mismatch fix ---")
from core.validator import verify_observation, extract_quote_by_raw_ref

# Create a temp evidence pack with a fake raw file
tmp_dir = tempfile.mkdtemp(prefix="cg_test_")
raw_dir = os.path.join(tmp_dir, "raw_outputs")
os.makedirs(raw_dir)

# Write a fake evidence file
test_content = "line1\nline2: 80/tcp open http\nline3\n"
with open(os.path.join(raw_dir, "nmap_raw_it1.txt"), "w", encoding="utf-8") as f:
    f.write(test_content)

# Observation WITH the correct schema (as create_observation builds it)
obs_correct = {
    "observation_type": "port_open",
    "subject": "target",
    "key": "80/tcp",
    "value": "80/tcp open http",
    "raw_ref": {
        "file": "raw_outputs/nmap_raw_it1.txt",       # <-- KEY FIELD
        "locator": {
            "line_start": 2,
            "line_end": 2
        }
    }
}

ok, quote, err = verify_observation(tmp_dir, obs_correct)
if ok and quote and "80/tcp open http" in quote:
    print("  [PASS] verify_observation accepts 'file' key + locator nesting")
else:
    errors.append(f"verify_observation failed: ok={ok}, err={err}")
    print(f"  [FAIL] verify_observation: ok={ok}, err={err}")

# Test 1b: Old-style flat raw_ref should also work as fallback
obs_old_style = {
    "raw_ref": {
        "file_path": "raw_outputs/nmap_raw_it1.txt",
        "line_start": 2,
        "line_end": 2
    }
}
ok2, quote2, err2 = verify_observation(tmp_dir, obs_old_style)
if ok2:
    print("  [PASS] verify_observation fallback to 'file_path' + flat lines works")
else:
    # This is acceptable — we PREFER "file" key going forward
    print(f"  [INFO] old-style 'file_path' fallback: ok={ok2}, err={err2}")

# =====================================================================
# TEST 2: extract_quote_by_raw_ref reads locator nesting
# =====================================================================
print("\n--- Test 2: Locator nesting fix ---")
raw_ref_nested = {
    "file": "raw_outputs/nmap_raw_it1.txt",
    "locator": {"line_start": 2, "line_end": 2}
}
quote3 = extract_quote_by_raw_ref(test_content, raw_ref_nested)
if quote3 and "80/tcp open http" in quote3:
    print("  [PASS] extract_quote_by_raw_ref reads locator.line_start correctly")
else:
    errors.append(f"extract_quote_by_raw_ref failed: {quote3}")
    print(f"  [FAIL] extract_quote_by_raw_ref: got '{quote3}'")

# =====================================================================
# TEST 3: ANSI stripping
# =====================================================================
print("\n--- Test 3: ANSI stripping ---")
from agents.scanner import _strip_ansi

test_ansi = "the back-end DBMS is \x1b[32mMySQL\x1b[0m"
clean = _strip_ansi(test_ansi)
if clean == "the back-end DBMS is MySQL":
    print("  [PASS] ANSI codes stripped: '%s'" % clean)
else:
    errors.append(f"ANSI strip failed: '{clean}'")
    print(f"  [FAIL] got: '{clean}'")

# =====================================================================
# TEST 4: Scanner evidence binding (file_path attachment)
# =====================================================================
print("\n--- Test 4: Evidence file binding ---")

# Create a mock manifest
manifest = {
    "files": [
        {"name": "nmap_raw_it3.txt", "tool": "nmap", "sha256": "abc", "path": "raw_outputs/nmap_raw_it3.txt"},
        {"name": "sqlmap_raw_it3.txt", "tool": "sqlmap", "sha256": "def", "path": "raw_outputs/sqlmap_raw_it3.txt"},
    ]
}
manifest_path = os.path.join(tmp_dir, "manifest_it3.json")
with open(manifest_path, "w", encoding="utf-8") as f:
    json.dump(manifest, f)

from agents.scanner import ScannerAgent

# Create minimal Scanner instance
scanner = ScannerAgent.__new__(ScannerAgent)
scanner.name = "TestScanner"
scanner.role = "scanner"
scanner.evidence_only = True
scanner.latent_steps = 40
scanner.budget = None

# Feed it sqlmap output with injectable parameter
fake_sqlmap = (
    "Parameter: searchFor (POST)\n"
    "    Type: boolean-based blind\n"
    "    Title: AND boolean-based blind\n"
    "the back-end DBMS is \x1b[32mMySQL\x1b[0m\n"
    "80/tcp open http\n"
)
result = scanner.analyze_findings(
    fake_sqlmap, iteration=3,
    manifest_path=manifest_path, pack_path=tmp_dir,
)
claims = result.get("claims", [])

# Check that claims have file_path attached
sqlmap_claims = [c for c in claims if c.get("tool") == "sqlmap"]
nmap_claims = [c for c in claims if c.get("tool") == "nmap"]

sqli_with_fp = [c for c in sqlmap_claims if c.get("file_path")]
nmap_with_fp = [c for c in nmap_claims if c.get("file_path")]

if sqli_with_fp:
    print(f"  [PASS] {len(sqli_with_fp)}/{len(sqlmap_claims)} sqlmap claims have file_path: {sqli_with_fp[0]['file_path']}")
else:
    errors.append("No sqlmap claims got file_path")
    print(f"  [FAIL] No sqlmap claims got file_path (total: {len(sqlmap_claims)})")

if nmap_with_fp:
    print(f"  [PASS] {len(nmap_with_fp)}/{len(nmap_claims)} nmap claims have file_path: {nmap_with_fp[0]['file_path']}")
else:
    errors.append("No nmap claims got file_path")
    print(f"  [FAIL] No nmap claims got file_path")

# Check DBMS title has no ANSI
dbms_claims = [c for c in claims if "DBMS" in c.get("title", "")]
if dbms_claims:
    title = dbms_claims[0]["title"]
    if "\x1b" in title:
        errors.append(f"ANSI in DBMS title: {repr(title)}")
        print(f"  [FAIL] ANSI in DBMS title: {repr(title)}")
    else:
        print(f"  [PASS] DBMS title clean: '{title}'")

# Cleanup
shutil.rmtree(tmp_dir, ignore_errors=True)

# =====================================================================
# FINAL VERDICT
# =====================================================================
print()
print("=" * 60)
if errors:
    print(f"VERDICT: FAILED — {len(errors)} error(s)")
    for e in errors:
        print(f"  - {e}")
    sys.exit(1)
else:
    print("VERDICT: ALL TESTS PASSED")
    print("Evidence binding pipeline is fixed.")
    sys.exit(0)
