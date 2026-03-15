import json
from core.execution_signature import verify_integrity, PROTECTED_FILES, compute_file_hash

sig_path = "config/execution_signature.json"
with open(sig_path, "r") as f:
    sig = json.load(f)

print("=== Secure Boot Signature Audit ===")
print(f"Protected files: {len(PROTECTED_FILES)}")
print(f"Stored hashes:   {len(sig.get('hashes', {}))}")
print()

all_ok = True
for fname in PROTECTED_FILES:
    stored = sig.get("hashes", {}).get(fname, None)
    current = compute_file_hash(fname)
    match = stored == current
    status = "OK" if match else "MISMATCH"
    if not match:
        all_ok = False
    print(f"  [{status}] {fname}")
    if not match:
        print(f"         stored:  {stored}")
        print(f"         current: {current}")

print()
result = verify_integrity()
print(f"Final verify_integrity(): {'PASS' if result else 'FAIL'}")
