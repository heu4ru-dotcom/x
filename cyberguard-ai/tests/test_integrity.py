"""
Tests for Phase 3: Integrity Guard + Explainable Rejection Feedback.
"""

import json
import os
import sys
import tempfile
import shutil

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.observations import ObservationType, create_observation
from core.integrity_guard import (
    compute_content_hash, compute_hmac_signature, verify_hmac_signature,
    sign_observation, verify_observation_integrity, sign_all_observations,
    verify_all_observations, save_integrity_manifest, load_integrity_manifest,
    IntegrityRecord,
)
from core.rejection_feedback import (
    create_feedback, RejectionReason, RejectionFeedback, ValidationReport,
)
from core.validator import verify_observation

passed = 0
errors = []

# =====================================================================
# Setup: Create a temporary evidence pack
# =====================================================================
tmp_dir = tempfile.mkdtemp(prefix="cg_phase3_test_")
raw_dir = os.path.join(tmp_dir, "raw_outputs")
os.makedirs(raw_dir, exist_ok=True)

# Write a fake nmap output
nmap_content = "Starting Nmap 7.94\n80/tcp   open  http    Apache/2.4.41\n443/tcp  open  https   nginx/1.18\nNmap done: 1 IP address\n"
with open(os.path.join(raw_dir, "nmap_0.txt"), "w", encoding="utf-8") as f:
    f.write(nmap_content)

# Create a test observation pointing to that file
test_obs = create_observation(
    ObservationType.PORT_OPEN, "port:80", "port_status", "open",
    file_path="raw_outputs/nmap_0.txt", line_start=2, line_end=2,
    target_host="example.com",
)

print("=" * 60)
print("PHASE 3: INTEGRITY GUARD + REJECTION FEEDBACK TESTS")
print("=" * 60)

# =====================================================================
# TEST 1: Content hash computation
# =====================================================================
print("\n--- Test 1: Content hash computation ---")
h1 = compute_content_hash("80/tcp   open  http    Apache/2.4.41")
h2 = compute_content_hash("80/tcp   open  http    Apache/2.4.41")
h3 = compute_content_hash("80/tcp   open  http    Apache/2.4.42")  # Tampered

if h1 == h2 and h1 != h3:
    passed += 1
    print("  [PASS] Same content = same hash, different content = different hash")
else:
    errors.append("Hash determinism failed")
    print("  [FAIL] Hash computation not deterministic")

# =====================================================================
# TEST 2: HMAC signing and verification
# =====================================================================
print("\n--- Test 2: HMAC signing and verification ---")
sig = compute_hmac_signature(h1)
if verify_hmac_signature(h1, sig):
    passed += 1
    print("  [PASS] HMAC signature verified correctly")
else:
    errors.append("HMAC verification failed")
    print("  [FAIL] HMAC signature did not verify")

# Tampered signature should fail
if not verify_hmac_signature(h1, "tampered_signature_value"):
    passed += 1
    print("  [PASS] Tampered HMAC correctly rejected")
else:
    errors.append("Tampered HMAC accepted")
    print("  [FAIL] Tampered HMAC was accepted")

# =====================================================================
# TEST 3: Sign observation
# =====================================================================
print("\n--- Test 3: Sign observation from evidence ---")
record = sign_observation(test_obs, tmp_dir)
if record and record.observation_id == test_obs["observation_id"]:
    passed += 1
    print(f"  [PASS] Signed: hash={record.content_hash[:16]}...")
else:
    errors.append("sign_observation failed")
    print("  [FAIL] Could not sign observation")

# =====================================================================
# TEST 4: Verify untampered observation
# =====================================================================
print("\n--- Test 4: Verify untampered observation ---")
verdict = verify_observation_integrity(test_obs, record, tmp_dir)
if verdict.verified and verdict.reason == "VERIFIED":
    passed += 1
    print("  [PASS] Untampered evidence verified correctly")
else:
    errors.append(f"Verification failed: {verdict.reason}")
    print(f"  [FAIL] {verdict.reason}")

# =====================================================================
# TEST 5: Detect tampered evidence
# =====================================================================
print("\n--- Test 5: Detect tampered evidence ---")
# Tamper with the file
tampered_content = nmap_content.replace("Apache/2.4.41", "Apache/2.4.99-HACKED")
with open(os.path.join(raw_dir, "nmap_0.txt"), "w", encoding="utf-8") as f:
    f.write(tampered_content)

verdict2 = verify_observation_integrity(test_obs, record, tmp_dir)
if not verdict2.verified and verdict2.reason == "TAMPER_DETECTED":
    passed += 1
    print("  [PASS] TAMPER_DETECTED: evidence file was modified")
else:
    errors.append(f"Tamper not detected: {verdict2.reason}")
    print(f"  [FAIL] Expected TAMPER_DETECTED, got: {verdict2.reason}")

# Restore original content
with open(os.path.join(raw_dir, "nmap_0.txt"), "w", encoding="utf-8") as f:
    f.write(nmap_content)

# =====================================================================
# TEST 6: Manifest save/load roundtrip
# =====================================================================
print("\n--- Test 6: Manifest save/load roundtrip ---")
records = sign_all_observations([test_obs], tmp_dir)
manifest_path = os.path.join(tmp_dir, "integrity_manifest.json")
save_integrity_manifest(records, manifest_path)

loaded = load_integrity_manifest(manifest_path)
if len(loaded) == 1 and list(loaded.values())[0].content_hash == record.content_hash:
    passed += 1
    print("  [PASS] Manifest saved and loaded correctly")
else:
    errors.append("Manifest roundtrip failed")
    print("  [FAIL] Manifest data mismatch")

# =====================================================================
# TEST 7: Batch verification
# =====================================================================
print("\n--- Test 7: Batch verification ---")
all_ok, verdicts = verify_all_observations([test_obs], records, tmp_dir)
if all_ok and len(verdicts) == 1 and verdicts[0].verified:
    passed += 1
    print("  [PASS] Batch verification: all passed")
else:
    errors.append("Batch verification failed")
    print(f"  [FAIL] all_ok={all_ok}")

# =====================================================================
# TEST 8: Rejection feedback creation
# =====================================================================
print("\n--- Test 8: Rejection feedback creation ---")
bad_obs = {"observation_id": "test123", "observation_type": "PORT_OPEN",
           "raw_ref": {"file": "nonexistent.txt", "locator": {"line_start": 1, "line_end": 1}}}
fb = create_feedback(bad_obs, RejectionReason.FILE_NOT_FOUND,
                     expected="Evidence at nonexistent.txt", actual="File missing")

if (fb.reason == RejectionReason.FILE_NOT_FOUND
    and "does not exist" in fb.explanation
    and "raw_outputs" in fb.suggestion):
    passed += 1
    print("  [PASS] Feedback has explanation + suggestion")
else:
    errors.append("Feedback content wrong")
    print(f"  [FAIL] {fb.explanation}")

# =====================================================================
# TEST 9: Feedback to_agent_prompt format
# =====================================================================
print("\n--- Test 9: Feedback agent prompt format ---")
prompt = fb.to_agent_prompt()
if "[REJECTION FEEDBACK]" in prompt and "FILE_NOT_FOUND" in prompt and "[/REJECTION FEEDBACK]" in prompt:
    passed += 1
    print("  [PASS] Agent prompt has correct format")
else:
    errors.append("Agent prompt format wrong")
    print(f"  [FAIL] Missing markers")

# =====================================================================
# TEST 10: ValidationReport aggregation
# =====================================================================
print("\n--- Test 10: ValidationReport aggregation ---")
report = ValidationReport(total=5, accepted=3, rejected=2, feedbacks=[fb])
report_dict = report.to_dict()
agent_ctx = report.to_agent_context()

if (report_dict["acceptance_rate"] == 0.6
    and "VALIDATION REPORT" in agent_ctx
    and len(report_dict["feedbacks"]) == 1):
    passed += 1
    print("  [PASS] Report: 60% acceptance, 1 feedback, agent context generated")
else:
    errors.append("Report aggregation wrong")
    print(f"  [FAIL] rate={report_dict['acceptance_rate']}")

# =====================================================================
# TEST 11: Validator integration — feedback attached on rejection
# =====================================================================
print("\n--- Test 11: Validator feedback on FILE_NOT_FOUND ---")
missing_obs = create_observation(
    ObservationType.PORT_OPEN, "port:22", "port_status", "open",
    file_path="raw_outputs/missing_file.txt", line_start=1, line_end=1,
)
ok, quote, reason = verify_observation(tmp_dir, missing_obs)
if not ok and "_feedback" in missing_obs:
    fb_data = missing_obs["_feedback"]
    if fb_data["reason"] == "FILE_NOT_FOUND":
        passed += 1
        print("  [PASS] Validator attached FILE_NOT_FOUND feedback to rejected obs")
    else:
        errors.append(f"Wrong feedback reason: {fb_data['reason']}")
        print(f"  [FAIL] reason={fb_data['reason']}")
else:
    errors.append("No feedback attached to rejected obs")
    print(f"  [FAIL] ok={ok}, has_feedback={'_feedback' in missing_obs}")

# =====================================================================
# TEST 12: Validator — MISSING_RAW_REF feedback
# =====================================================================
print("\n--- Test 12: Validator feedback on MISSING_RAW_REF ---")
no_ref_obs = {"observation_id": "noref123", "observation_type": "PORT_OPEN"}
ok2, _, reason2 = verify_observation(tmp_dir, no_ref_obs)
if not ok2 and no_ref_obs.get("_feedback", {}).get("reason") == "MISSING_RAW_REF":
    passed += 1
    print("  [PASS] MISSING_RAW_REF feedback attached correctly")
else:
    errors.append("MISSING_RAW_REF feedback not attached")
    print(f"  [FAIL] reason={reason2}")

# =====================================================================
# Cleanup
# =====================================================================
shutil.rmtree(tmp_dir, ignore_errors=True)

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
    print("Integrity Guard and Rejection Feedback are fully functional.")
print("=" * 60)
