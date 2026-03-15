"""
Verification: Refiner verbatim fix + Validator path fallback.
"""
import sys, os, json, tempfile, shutil
sys.path.insert(0, '.')
os.environ['CG_SECURE_BOOT_ADMIN'] = '1'

errors = []

print("=" * 60)
print("TEST SUITE: Session 46 Fixes")
print("=" * 60)

# =====================================================================
# TEST 1: Validator path fallback (raw_outputs/ prefix)
# =====================================================================
print("\n--- Test 1: Validator raw_outputs/ fallback ---")
from core.validator import load_raw_content

tmp_dir = tempfile.mkdtemp(prefix="cg_test_")
raw_dir = os.path.join(tmp_dir, "raw_outputs")
os.makedirs(raw_dir)

# File is at raw_outputs/sqlmap_0.txt
with open(os.path.join(raw_dir, "sqlmap_0.txt"), "w", encoding="utf-8") as f:
    f.write("Parameter: searchFor (POST)\nType: boolean-based blind\n")

# Try loading with bare filename (no raw_outputs/ prefix)
content = load_raw_content(tmp_dir, "sqlmap_0.txt")
if content and "searchFor" in content:
    print("  [PASS] Fallback: 'sqlmap_0.txt' resolved to raw_outputs/sqlmap_0.txt")
else:
    errors.append("Fallback failed for sqlmap_0.txt")
    print("  [FAIL] Could not load sqlmap_0.txt via fallback")

# Also test direct path still works
content2 = load_raw_content(tmp_dir, "raw_outputs/sqlmap_0.txt")
if content2 and "searchFor" in content2:
    print("  [PASS] Direct path 'raw_outputs/sqlmap_0.txt' still works")
else:
    errors.append("Direct path broken")
    print("  [FAIL] Direct path broken")

# =====================================================================
# TEST 2: Refiner trusts Critic-validated findings
# =====================================================================
print("\n--- Test 2: Refiner trusts Critic-verified findings ---")
from agents.refiner import RefinerAgent
from core.latent_mas import WorkingMemory

refiner = RefinerAgent.__new__(RefinerAgent)
refiner.name = "TestRefiner"
refiner.role = "test"
refiner.model_loader = None
refiner.latent_steps = 40
refiner.working_memory = None

# Simulate Critic output with verbatim_quote set
critic_output = [
    {
        "title": "SQL Injection: searchFor (POST)",
        "severity": "Critical",
        "evidence_snippet": "Parameter: searchFor (POST)",  # Critic may have swapped this
        "tool": "sqlmap",
        "status": "confirmed",
        "confidence_label": "CONFIRMED",
        "verbatim_quote": "Parameter: searchFor (POST)",
        "raw_ref": {"file": "raw_outputs/sqlmap_raw_it3.txt"},
        "file_path": "raw_outputs/sqlmap_raw_it3.txt",
    },
    {
        "title": "DBMS Fingerprint: MySQL",
        "severity": "Medium",
        "evidence_snippet": "the back-end DBMS is MySQL",
        "tool": "sqlmap",
        "status": "confirmed",
        "confidence_label": "CONFIRMED",
        "verbatim_quote": "the back-end DBMS is MySQL",
    }
]

# Evidence text does NOT contain the exact snippet (simulating the real bug)
fake_evidence = "[RAW_FILE name=nmap.txt]\nSome unrelated content\n[/RAW_FILE]"

prev_mem = WorkingMemory(
    kv_caches=[],
    input_context=fake_evidence,
    narrative="test",
    structured_findings=critic_output,
    latent_steps=40,
    pack_path=tmp_dir,
)

# Call generate_latent_thoughts
refiner.generate_latent_thoughts("test task", prev_mem, iteration=0)

result_findings = refiner.working_memory.structured_findings
if len(result_findings) == 2:
    print("  [PASS] Refiner kept 2/2 Critic-verified findings (was 0/2 before fix)")
else:
    errors.append("Refiner dropped Critic-verified findings: %d/2" % len(result_findings))
    print("  [FAIL] Refiner kept %d/2 findings" % len(result_findings))

# =====================================================================
# TEST 3: Refiner still drops unverified findings
# =====================================================================
print("\n--- Test 3: Refiner still drops unverified findings ---")

unverified_findings = [
    {
        "title": "Fake Finding",
        "severity": "High",
        "evidence_snippet": "THIS STRING DOES NOT EXIST ANYWHERE",
        "tool": "unknown",
        "status": "suspected",
        # No confidence_label, no verbatim_quote
    }
]

prev_mem2 = WorkingMemory(
    kv_caches=[],
    input_context=fake_evidence,
    narrative="test",
    structured_findings=unverified_findings,
    latent_steps=40,
)

refiner.working_memory = None
refiner.generate_latent_thoughts("test task", prev_mem2, iteration=0)
unverified_result = refiner.working_memory.structured_findings
if len(unverified_result) == 0:
    print("  [PASS] Refiner correctly dropped 1 unverified finding")
else:
    errors.append("Refiner kept unverified finding!")
    print("  [FAIL] Refiner kept %d unverified findings" % len(unverified_result))

# Cleanup
shutil.rmtree(tmp_dir, ignore_errors=True)

# =====================================================================
# VERDICT
# =====================================================================
print()
print("=" * 60)
if errors:
    print("VERDICT: FAILED - %d error(s)" % len(errors))
    for e in errors:
        print("  - %s" % e)
    sys.exit(1)
else:
    print("VERDICT: ALL 3 TESTS PASSED")
    sys.exit(0)
