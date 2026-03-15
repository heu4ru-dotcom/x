"""
Definitive simulation to reproduce the findings_out=0 bug.
Tests the exact code path: think() -> generate_latent_thoughts() -> WorkingMemory propagation.
"""
import sys, os
sys.path.insert(0, '.')
os.environ['CG_SECURE_BOOT_ADMIN'] = '1'

from core.latent_mas import WorkingMemory

# Step 1: Simulate seed memory (as created by _seed_initial_memory)
seed = WorkingMemory(
    kv_caches=[],
    input_context='test evidence',
    narrative='Initial evidence.',
    structured_findings=[],  # 0 findings in seed
    latent_steps=0,
    pack_path='test_pack',
    manifest_path='test_manifest',
)
print("1. Seed WM: findings=%d" % len(seed.structured_findings))

# Step 2: Simulate what Scanner does inside generate_latent_thoughts
fake_claims = [{'title': 'claim_%d' % i} for i in range(37)]
scanner_wm = WorkingMemory(
    kv_caches=[],
    input_context='evidence text',
    narrative='[FINDINGS_JSON]...[/FINDINGS_JSON]',
    structured_findings=fake_claims,
    latent_steps=40,
    pack_path='test_pack',
    manifest_path='test_manifest',
)
print("2. Scanner WM created: findings=%d" % len(scanner_wm.structured_findings))

# Step 3: Simulate think() return payload
payload = {
    'agent': 'Scanner',
    'role': 'test',
    'response': 'narrative',
    'memory': scanner_wm,
}

# Step 4: Simulate sequential_collaboration extraction
new_state = payload.get('memory')
ns_type = type(new_state).__name__
ns_findings = len(new_state.structured_findings) if new_state else -1
print("3. payload.get('memory'): type=%s, findings=%d" % (ns_type, ns_findings))

# Step 5: State update
if new_state is None:
    _moving_state = seed
    print("4. WARNING: new_state is None, keeping seed")
else:
    _moving_state = new_state
    findings_out = len(_moving_state.structured_findings)
    print("4. _moving_state updated: findings_out=%d" % findings_out)

# Step 6: Verify the dataclass field is actually a list (not a property or something weird)
print()
print("=== DATACLASS FIELD INSPECTION ===")
print("type(structured_findings): %s" % type(scanner_wm.structured_findings).__name__)
print("is list: %s" % isinstance(scanner_wm.structured_findings, list))
print("id(scanner_wm.structured_findings): %d" % id(scanner_wm.structured_findings))
print("id(_moving_state.structured_findings): %d" % id(_moving_state.structured_findings))
print("same object: %s" % (id(scanner_wm.structured_findings) == id(_moving_state.structured_findings)))

# Step 7: Final verdict
print()
findings_out = len(_moving_state.structured_findings)
if findings_out == 37:
    print("VERDICT: Propagation works in isolation.")
    print("The bug must be a RUNTIME condition (exception, thread safety, or code path divergence).")
else:
    print("VERDICT: BUG REPRODUCED - findings_out=%d" % findings_out)

# Step 8: Test if mutable default argument causes corruption
print()
print("=== MUTABLE DEFAULT CHECK ===")
wm_a = WorkingMemory(kv_caches=[], input_context='', narrative='', structured_findings=[{'x': 1}], latent_steps=0)
wm_b = WorkingMemory(kv_caches=[], input_context='', narrative='', structured_findings=[], latent_steps=0)
print("wm_a.structured_findings: %d" % len(wm_a.structured_findings))
print("wm_b.structured_findings: %d" % len(wm_b.structured_findings))
print("Shared reference: %s" % (wm_a.structured_findings is wm_b.structured_findings))
