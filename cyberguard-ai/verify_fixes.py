"""
AntiKraft Verification Script v2:
Confirms all bugs are fixed in scanner.py and latent_mas.py
Uses AST-based analysis for accuracy.
"""
import ast
import sys
import os

os.chdir(r"g:\shanon ai agent\cyberguard-ai")

errors = []

# =============================================
# CHECK 1: scanner.py - structured_findings consistency (AST-based)
# =============================================
print("=" * 60)
print("CHECK 1: scanner.py - variable consistency (AST)")
print("=" * 60)

with open("agents/scanner.py", "r", encoding="utf-8") as f:
    tree = ast.parse(f.read(), filename="scanner.py")

# Find the generate_latent_thoughts function inside ScannerAgent
func_node = None
for node in ast.walk(tree):
    if isinstance(node, ast.ClassDef) and node.name == "ScannerAgent":
        for item in node.body:
            if isinstance(item, ast.FunctionDef) and item.name == "generate_latent_thoughts":
                func_node = item
                break

if func_node is None:
    errors.append("generate_latent_thoughts not found in ScannerAgent!")
    print("  *** BUG: Function not found! ***")
else:
    # Collect all Name stores (assignments) and loads (references) for 'structured_findings'
    assigns = []
    loads = []
    for node in ast.walk(func_node):
        if isinstance(node, ast.Name) and node.id == "structured_findings":
            if isinstance(node.ctx, ast.Store):
                assigns.append(node.lineno)
            elif isinstance(node.ctx, ast.Load):
                loads.append(node.lineno)

    print(f"  Assigned at lines: {assigns}")
    print(f"  Referenced at lines: {loads}")

    if not assigns:
        errors.append("structured_findings is never assigned in generate_latent_thoughts!")
        print("  *** BUG: Never assigned! ***")
    elif loads:
        first_assign = min(assigns)
        bad_refs = [r for r in loads if r < first_assign]
        if bad_refs:
            errors.append(f"NameError risk: structured_findings used before assignment at lines {bad_refs}")
            print(f"  *** BUG: Referenced BEFORE assignment at lines {bad_refs} ***")
        else:
            print("  OK: All references come AFTER assignment. No NameError possible.")
    else:
        print("  OK: Assigned but never loaded (unlikely but safe).")

# =============================================
# CHECK 2: latent_mas.py - No dead code
# =============================================
print()
print("=" * 60)
print("CHECK 2: latent_mas.py - no duplicate returns")
print("=" * 60)

with open("core/latent_mas.py", "r", encoding="utf-8") as f:
    tree2 = ast.parse(f.read(), filename="latent_mas.py")

seq_func = None
for node in ast.walk(tree2):
    if isinstance(node, ast.FunctionDef) and node.name == "sequential_collaboration":
        seq_func = node
        break

if seq_func is None:
    errors.append("sequential_collaboration not found!")
    print("  *** BUG: Function not found! ***")
else:
    # Count direct return statements (not nested in inner functions)
    returns = []
    for child in ast.walk(seq_func):
        if isinstance(child, ast.Return):
            returns.append(child.lineno)

    print(f"  Return statements found: {len(returns)} at lines {returns}")
    if len(returns) > 1:
        errors.append(f"Dead code: {len(returns)} return statements in sequential_collaboration")
        print("  *** WARNING: Duplicate returns = dead code! ***")
    else:
        print("  OK: Single return - no dead code.")

# =============================================
# CHECK 3: Memory propagation path
# =============================================
print()
print("=" * 60)
print("CHECK 3: latent_mas.py - memory propagation")
print("=" * 60)

with open("core/latent_mas.py", "r", encoding="utf-8") as f:
    lm_lines = f.readlines()

has_memory_get = any('payload.get("memory")' in line for line in lm_lines)
has_moving_update = any("_moving_state = new_state" in line for line in lm_lines)
has_audit_log = any("[MAS_Audit]" in line for line in lm_lines)

print(f"  payload.get('memory'): {'FOUND' if has_memory_get else 'MISSING'}")
print(f"  _moving_state = new_state: {'FOUND' if has_moving_update else 'MISSING'}")
print(f"  [MAS_Audit] log: {'FOUND' if has_audit_log else 'MISSING'}")

if has_memory_get and has_moving_update and has_audit_log:
    print("  OK: Full propagation chain intact.")
else:
    missing = []
    if not has_memory_get: missing.append("memory extraction")
    if not has_moving_update: missing.append("state update")
    if not has_audit_log: missing.append("audit log")
    errors.append(f"Propagation chain broken: missing {missing}")

# =============================================
# CHECK 4: Observations.py - SQLi types
# =============================================
print()
print("=" * 60)
print("CHECK 4: observations.py - SQLi ObservationType")
print("=" * 60)

with open("core/observations.py", "r", encoding="utf-8") as f:
    obs_src = f.read()

required = ["VULNERABLE_PARAMETER", "SQL_INJECTION_PAYLOAD", "DBMS_FINGERPRINT", "FORM_INPUT"]
for r in required:
    status = "OK" if r in obs_src else "MISSING"
    print(f"  {status}: {r}")
    if r not in obs_src:
        errors.append(f"Missing ObservationType: {r}")

# =============================================
# CHECK 5: UTF-8 safety in scanner.py
# =============================================
print()
print("=" * 60)
print("CHECK 5: scanner.py - UTF-8 strictness")
print("=" * 60)

with open("agents/scanner.py", "r", encoding="utf-8") as f:
    scanner_lines = f.readlines()

in_load = False
utf8_strict = True
for i, line in enumerate(scanner_lines, 1):
    if "def load_evidence_text" in line:
        in_load = True
    if in_load and 'errors="replace"' in line:
        errors.append(f"UTF-8 non-strict at line {i}")
        print(f"  *** BUG at line {i}: errors='replace' still present ***")
        utf8_strict = False
        break
    if in_load and line.strip().startswith("def ") and "load_evidence_text" not in line:
        break

if utf8_strict:
    print("  OK: No errors='replace' in load_evidence_text - strict UTF-8.")

# =============================================
# CHECK 6: Full AST parse of all 7 files
# =============================================
print()
print("=" * 60)
print("CHECK 6: AST Parse all files")
print("=" * 60)

files = [
    "agents/scanner.py",
    "core/latent_mas.py",
    "core/observations.py",
    "core/tool_adapters/sqlmap_adapter.py",
    "core/tool_adapters/curl_adapter.py",
    "scripts/run_evidence_scan.py",
    "agents/critic.py",
]

for fp in files:
    try:
        with open(fp, "r", encoding="utf-8") as fh:
            ast.parse(fh.read(), filename=fp)
        print(f"  OK  {fp}")
    except SyntaxError as e:
        errors.append(f"SyntaxError in {fp}: {e}")
        print(f"  FAIL {fp}: {e}")

# =============================================
# FINAL VERDICT
# =============================================
print()
print("=" * 60)
if errors:
    print(f"VERDICT: FAILED - {len(errors)} issue(s) found:")
    for e in errors:
        print(f"  - {e}")
    sys.exit(1)
else:
    print("VERDICT: ALL 6 CHECKS PASSED")
    print("No NameErrors, no dead code, propagation intact,")
    print("SQLi types present, UTF-8 strict, all files compile.")
    sys.exit(0)
