"""Verify Session 57 fixes: no observations.jsonl parsing, dedup, clean titles."""
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

PACK = "evidence_packs/evidence_pack_20260224_205926"
passed = 0
failed = 0

def test(name, condition, detail=""):
    global passed, failed
    if condition:
        passed += 1
        print(f"  [PASS] {name}")
    else:
        failed += 1
        print(f"  [FAIL] {name}: {detail}")

# --- TEST 1: Scanner no longer loads observations.jsonl ---
print("\n=== TEST 1: Scanner skips observations.jsonl ===")
from agents.scanner import ScannerAgent
from core.model_loader import ModelLoader
ml = ModelLoader()
scanner = ScannerAgent(ml)
manifest_path = os.path.join(PACK, "raw_outputs", "manifest_it3.json")
evidence = scanner.load_evidence_text(PACK, manifest_path)
test("observations.jsonl NOT in evidence", "observations_layer" not in evidence)
test("No observation JSON in evidence", '"observation_type"' not in evidence)
test("Sqlmap tool output IS loaded", "sqlmap" in evidence)

# --- TEST 2: Claims should be clean (no JSON corruption) ---
print("\n=== TEST 2: No corrupted DBMS titles ===")
result = scanner.analyze_findings(evidence, PACK, manifest_path)
claims_out = result.get("claims", [])
for c in claims_out:
    title = c.get("title", "")
    if "schema_version" in title or "timestamp" in title:
        test(f"Title clean: {title[:50]}", False, "JSON fragment in title")
        break
else:
    test("All titles clean (no JSON fragments)", True)

# --- TEST 3: Deduplication ===
print("\n=== TEST 3: Claim deduplication ===")
titles = [c.get("title") for c in claims_out]
title_tool_pairs = [(c.get("title"), c.get("tool")) for c in claims_out]
unique_pairs = set(title_tool_pairs)
dup_count = len(title_tool_pairs) - len(unique_pairs)
test(f"No duplicates (was {dup_count})", dup_count == 0, f"{dup_count} duplicates remain")
test(f"Claims count reasonable (got {len(claims_out)})", len(claims_out) <= 20,
     f"too many: {len(claims_out)}")
print(f"  INFO: {len(claims_out)} unique claims after dedup")

# --- TEST 4: Source and evidence_file populated ---
print("\n=== TEST 4: Source/evidence_file populated ===")
for c in claims_out:
    src = c.get("source", "")
    efile = c.get("evidence_file", "")
    if src == "unknown" or not src:
        test(f"source set for {c['title'][:40]}", False, f"source={src}")
        break
    if not efile:
        test(f"evidence_file set for {c['title'][:40]}", False, "empty")
        break
else:
    test("All claims have source and evidence_file", True)

# --- TEST 5: evidence_snippet should NOT contain JSON blobs ---
print("\n=== TEST 5: Evidence snippets clean ===")
clean = True
for c in claims_out:
    snip = c.get("evidence_snippet", "")
    if "schema_version" in snip or "hmac_signature" in snip:
        test(f"Snippet clean: {c['title'][:40]}", False, f"JSON in snippet: {snip[:80]}")
        clean = False
        break
if clean:
    test("All snippets clean (no JSON blobs)", True)

# --- TEST 6: Critic validation on cleaned claims ---
print("\n=== TEST 6: Critic validation ===")
from agents.critic import CriticAgent
critic = CriticAgent(ml)
vr = critic._validate_claims(claims_out, PACK, "")
s = vr["summary"]
total = s["validated_ok"] + s["rejected_soft"] + s["rejected_integrity"]
ratio = s["validated_ok"] / total * 100 if total else 0
test(f"Validation rate >= 60% (got {ratio:.0f}%: {s['validated_ok']}/{total})", ratio >= 60)
test(f"No integrity rejections (got {s['rejected_integrity']})", s["rejected_integrity"] == 0)
print(f"  INFO: validated={s['validated_ok']}, soft_reject={s['rejected_soft']}, integrity={s['rejected_integrity']}")

# --- TEST 7: Secure Boot ---
print("\n=== TEST 7: Secure Boot ===")
from core.execution_signature import verify_integrity
result = verify_integrity()
test("Secure Boot verified", result[0], str(result))

# --- Print all claim titles ---
print("\n=== UNIQUE CLAIMS LIST ===")
for i, c in enumerate(claims_out, 1):
    print(f"  {i}. [{c.get('severity','?')}] {c.get('title','?')} (tool={c.get('tool','?')})")

# --- Summary ---
print(f"\n{'='*60}")
total_tests = passed + failed
print(f"Results: {passed}/{total_tests} passed, {failed} failed")
if failed == 0:
    print("ALL TESTS PASSED")
else:
    print("SOME TESTS FAILED")
    sys.exit(1)
