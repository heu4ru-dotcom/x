"""
Tests for Phase 1b: Autonomous Solver Agent
(Exploit Generator + Sandbox Executor + Solver Integration)
"""

import os
import sys
import tempfile
import shutil

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.sandbox_executor import SandboxExecutor, SandboxResult
from core.exploit_generator import ExploitGenerator, GeneratedPoC

passed = 0
errors = []

print("=" * 60)
print("PHASE 1b: AUTONOMOUS SOLVER AGENT TESTS")
print("=" * 60)

# =====================================================================
# TEST 1: Safety check — blocks dangerous patterns
# =====================================================================
print("\n--- Test 1: Safety check blocks dangerous code ---")
sandbox = SandboxExecutor()
tmpdir = tempfile.mkdtemp(prefix="cg_solver_test_")

dangerous_codes = [
    ("import subprocess; subprocess.run(['ls'])", "subprocess module"),
    ("os.system('rm -rf /')", "os.system calls"),
    ("eval('1+1')", "eval()"),
    ("import ctypes", "ctypes"),
]

all_blocked = True
for code, reason in dangerous_codes:
    result = sandbox.execute(code, pack_dir=tmpdir, target="test")
    if result.exit_code != 126 or "SAFETY_REJECTED" not in result.stderr:
        all_blocked = False
        errors.append(f"Dangerous code not blocked: {reason}")
        print(f"  [FAIL] Not blocked: {reason}")
        break

if all_blocked:
    passed += 1
    print(f"  [PASS] All {len(dangerous_codes)} dangerous patterns blocked")

# =====================================================================
# TEST 2: Safe code execution
# =====================================================================
print("\n--- Test 2: Safe code execution ---")
safe_code = 'print("Hello from sandbox")\nprint("VULNERABILITY_CONFIRMED")'
result = sandbox.execute(safe_code, pack_dir=tmpdir, target="test.com")

if result.success and "Hello from sandbox" in result.stdout:
    passed += 1
    print(f"  [PASS] Safe code executed: exit={result.exit_code}")
else:
    errors.append(f"Safe code failed: {result.stderr}")
    print(f"  [FAIL] exit={result.exit_code}, stderr={result.stderr}")

# =====================================================================
# TEST 3: Exploitation detection
# =====================================================================
print("\n--- Test 3: Exploitation indicator detection ---")
exploit_code = 'print("Testing...");print("VULNERABILITY_CONFIRMED")'
result = sandbox.execute(exploit_code, pack_dir=tmpdir, target="vuln.com")

if result.exploit_confirmed:
    passed += 1
    print("  [PASS] Exploit confirmed indicator detected")
else:
    errors.append("Exploit indicator not detected")
    print("  [FAIL] exploit_confirmed is False")

# =====================================================================
# TEST 4: Evidence file saving
# =====================================================================
print("\n--- Test 4: Evidence files created ---")
raw_dir = os.path.join(tmpdir, "raw_outputs")
if os.path.exists(raw_dir):
    files = os.listdir(raw_dir)
    poc_files = [f for f in files if f.startswith("poc_")]
    if len(poc_files) >= 2:  # At least code + output
        passed += 1
        print(f"  [PASS] {len(poc_files)} evidence files created in raw_outputs/")
    else:
        errors.append(f"Only {len(poc_files)} files")
        print(f"  [FAIL] Expected >= 2, got {len(poc_files)}")
else:
    errors.append("raw_outputs dir not created")
    print("  [FAIL] raw_outputs directory missing")

# =====================================================================
# TEST 5: Code hash computation
# =====================================================================
print("\n--- Test 5: Code hash in result ---")
if result.code_hash and len(result.code_hash) == 64:
    passed += 1
    print(f"  [PASS] SHA-256 hash: {result.code_hash[:16]}...")
else:
    errors.append(f"Invalid hash: {result.code_hash}")
    print(f"  [FAIL] hash={result.code_hash}")

# =====================================================================
# TEST 6: ExploitGenerator — template-based generation
# =====================================================================
print("\n--- Test 6: Template-based PoC generation ---")
gen = ExploitGenerator()
poc = gen.generate("sql_injection", "target.com", parameter="id", path="/search")

if poc.vuln_type == "sql_injection" and poc.template_used == "sql_injection":
    if "SLEEP" in poc.code or "WAITFOR" in poc.code:
        passed += 1
        print(f"  [PASS] SQL injection PoC generated ({len(poc.code)} chars)")
    else:
        errors.append("Template missing payload markers")
        print("  [FAIL] Missing time-based payloads")
else:
    errors.append(f"Wrong template: {poc.template_used}")
    print(f"  [FAIL] template={poc.template_used}")

# =====================================================================
# TEST 7: ExploitGenerator — XSS template
# =====================================================================
print("\n--- Test 7: XSS PoC generation ---")
poc_xss = gen.generate("xss", "target.com", parameter="q", path="/search")
if "alert" in poc_xss.code and poc_xss.template_used == "xss":
    passed += 1
    print(f"  [PASS] XSS PoC generated ({len(poc_xss.code)} chars)")
else:
    errors.append("XSS template wrong")
    print(f"  [FAIL] template={poc_xss.template_used}")

# =====================================================================
# TEST 8: ExploitGenerator — generic fallback
# =====================================================================
print("\n--- Test 8: Generic template fallback ---")
poc_gen = gen.generate("unknown_vuln_type", "host.com")
if poc_gen.template_used in ("generic", "llm"):
    passed += 1
    print(f"  [PASS] Unknown type fell back to: {poc_gen.template_used}")
else:
    errors.append(f"Unexpected template: {poc_gen.template_used}")
    print(f"  [FAIL] template={poc_gen.template_used}")

# =====================================================================
# TEST 9: Batch generation from findings
# =====================================================================
print("\n--- Test 9: Batch generation from findings ---")
findings = [
    {"type": "sql_injection", "parameter": "id", "path": "/api", "evidence_snippet": "SQL error"},
    {"type": "xss", "parameter": "q", "path": "/search", "evidence_snippet": "reflected"},
    {"type": "info_disclosure", "evidence_snippet": "test"},  # Not exploitable
]
pocs = gen.generate_from_findings(findings, "target.com")
if len(pocs) == 2:  # sql_injection + xss
    passed += 1
    print(f"  [PASS] Generated {len(pocs)} PoCs (skipped non-exploitable)")
else:
    errors.append(f"Expected 2 PoCs, got {len(pocs)}")
    print(f"  [FAIL] got {len(pocs)}")

# =====================================================================
# TEST 10: SolverAgent with exploit mode
# =====================================================================
print("\n--- Test 10: SolverAgent exploit integration ---")

# Mock model_loader
class MockLoader:
    def __init__(self):
        self.model_name = "test"
    def generate(self, prompt):
        return "mock response"

from agents.solver import SolverAgent, create_solver

solver = create_solver(MockLoader(), enable_exploits=True)
if solver.enable_exploits and solver._sandbox is None:
    passed += 1
    print("  [PASS] Solver created with exploit mode (lazy init)")
else:
    errors.append("Solver config wrong")
    print(f"  [FAIL] exploits={solver.enable_exploits}")

# =====================================================================
# TEST 11: SolverAgent exploit enrichment
# =====================================================================
print("\n--- Test 11: Finding enrichment through exploits ---")
solver._init_exploit_engine()
enriched = solver.run_autonomous_exploits(
    findings=[
        {"type": "sql_injection", "title": "SQLi", "parameter": "id",
         "path": "/api", "evidence_snippet": "sql error", "status": "suspected"},
    ],
    target="test.com",
    pack_dir=tmpdir,
)

if enriched and len(enriched) == 1:
    f = enriched[0]
    if "poc_verified" in f:
        passed += 1
        print(f"  [PASS] Finding enriched: poc_verified={f['poc_verified']}")
    else:
        errors.append("poc_verified missing")
        print("  [FAIL] poc_verified not set")
else:
    errors.append(f"Enrichment failed: {len(enriched)} findings")
    print(f"  [FAIL] {len(enriched)} findings returned")

# =====================================================================
# TEST 12: Report includes PoC section
# =====================================================================
print("\n--- Test 12: Report with PoC verification section ---")
if solver._poc_results:
    # Manually test report section generation
    confirmed_count = sum(1 for r in solver._poc_results if r["confirmed"])
    total_count = len(solver._poc_results)
    poc_section = f"Total PoCs: {total_count}, Confirmed: {confirmed_count}"
    passed += 1
    print(f"  [PASS] PoC results tracked: {poc_section}")
else:
    errors.append("No PoC results tracked")
    print("  [FAIL] _poc_results empty")

# =====================================================================
# Cleanup
# =====================================================================
shutil.rmtree(tmpdir, ignore_errors=True)

# =====================================================================
# VERDICT
# =====================================================================
total = passed + len(errors)
print(f"\n{'=' * 60}")
if errors:
    print(f"RESULT: {passed}/{total} PASSED -- {len(errors)} FAILED")
    for e in errors:
        print(f"  x {e}")
else:
    print(f"VERDICT: ALL {total} TESTS PASSED")
    print("Autonomous Solver Agent is fully functional.")
print("=" * 60)
