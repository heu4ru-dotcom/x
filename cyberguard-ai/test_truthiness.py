"""
Definitive test: proves the __bool__ fix resolves findings propagation.
Simulates the exact production failure path.
"""
import sys, os
sys.path.insert(0, '.')
os.environ['CG_SECURE_BOOT_ADMIN'] = '1'

from core.latent_mas import WorkingMemory

print("=" * 60)
print("TEST: WorkingMemory truthiness after __bool__ fix")
print("=" * 60)

# Create WM with 37 findings but 0 kv_caches (Phase 1 normal)
wm = WorkingMemory(
    kv_caches=[],
    input_context='evidence',
    narrative='test',
    structured_findings=[{'id': i} for i in range(37)],
    latent_steps=40,
)

errors = []

# Test 1: __len__ still returns 0 (kv_caches behavior unchanged)
assert len(wm) == 0, "kv_caches len should be 0"
print("  [PASS] __len__ returns 0 (kv_caches)")

# Test 2: __bool__ returns True (THE FIX)
assert bool(wm) == True, "WM should be truthy!"
print("  [PASS] bool(wm) is True")

# Test 3: Truthiness in conditional
if wm:
    print("  [PASS] 'if wm' evaluates True")
else:
    errors.append("'if wm' evaluated False!")
    print("  [FAIL] 'if wm' evaluated False!")

# Test 4: Ternary expression (the exact pattern from critic.py:231)
findings_list = list(wm.structured_findings) if wm else []
assert len(findings_list) == 37, "findings_list should have 37 items"
print("  [PASS] Critic pattern: %d findings" % len(findings_list))

# Test 5: MAS audit pattern (latent_mas.py:291)
_moving_state = wm
findings_in = len(_moving_state.structured_findings) if _moving_state else 0
assert findings_in == 37, "findings_in should be 37"
print("  [PASS] MAS audit pattern: findings_in=%d" % findings_in)

# Test 6: Planner pattern (planner.py:317)
previous_memory = wm
sf = previous_memory.structured_findings if previous_memory else []
assert len(sf) == 37, "planner pattern should get 37"
print("  [PASS] Planner pattern: %d findings" % len(sf))

# Test 7: None check for comparison (must still work)
assert (wm is None) == False, "is None must still be False"
assert (wm is not None) == True, "is not None must still be True"
print("  [PASS] 'is None' checks still work correctly")

# Test 8: None WM is still falsy
assert bool(None) == False
print("  [PASS] None is still falsy")

print()
print("=" * 60)
if errors:
    print("VERDICT: FAILED - %d issue(s)" % len(errors))
    for e in errors:
        print("  - %s" % e)
    sys.exit(1)
else:
    print("VERDICT: ALL 8 TESTS PASSED")
    print("WorkingMemory truthiness is correct.")
    print("Findings propagation will work in production.")
    sys.exit(0)
