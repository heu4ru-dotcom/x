"""
Zero Hallucination Gate Tests for CyberGuard-AI.

Verifies:
  1. Findings without evidence_snippet + evidence_path are rejected/downgraded
  2. Tool signature hits cannot become CONFIRMED without proof
  3. LEAD confidence tier works correctly
  4. Report gate separates LEADs from CONFIRMED/LIKELY
  5. Decision artifacts are saved correctly
"""

import sys
import json
import os
import tempfile
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from core.finding_contract import (
    validate_finding_contract,
    normalize_finding,
    apply_evidence_gate,
    VALID_CONFIDENCE_LEVELS,
)


# ---------------------------------------------------------------------------
# Test 1: Finding without evidence → auto-downgrade to LEAD
# ---------------------------------------------------------------------------
def test_c8_gate_missing_snippet():
    """C8: CONFIRMED finding without evidence_snippet → downgraded to LEAD."""
    finding = {
        "title": "SQL Injection in login form",
        "confidence_label": "CONFIRMED",
        # No evidence_snippet, no evidence_quotes, no raw_refs
    }
    result = apply_evidence_gate(finding)
    assert result["confidence_label"] == "LEAD", \
        f"Expected LEAD, got {result['confidence_label']}"
    assert "C8_AUTO_DOWNGRADE" in result.get("downgrade_reason", ""), \
        f"Missing downgrade reason: {result}"
    assert "MISSING_EVIDENCE_SNIPPET" in result["downgrade_reason"]
    print("[PASS] test_c8_gate_missing_snippet")


def test_c8_gate_missing_path():
    """C8: LIKELY finding with snippet but no evidence_path → downgraded to LEAD."""
    finding = {
        "title": "XSS in search parameter",
        "confidence_label": "LIKELY",
        "evidence_snippet": "<script>alert(1)</script>",
        # No raw_refs, no evidence_path
    }
    result = apply_evidence_gate(finding)
    assert result["confidence_label"] == "LEAD", \
        f"Expected LEAD, got {result['confidence_label']}"
    assert "MISSING_EVIDENCE_PATH" in result.get("downgrade_reason", "")
    print("[PASS] test_c8_gate_missing_path")


# ---------------------------------------------------------------------------
# Test 2: Signature hit → cannot be CONFIRMED without proof
# ---------------------------------------------------------------------------
def test_signature_hit_not_auto_confirmed():
    """Tool signature hit with snippet but no reproduction_steps → CONFIRMED downgraded."""
    finding = {
        "title": "CVE-2021-44228 Log4Shell",
        "confidence_label": "CONFIRMED",
        "evidence_snippet": "[nuclei] [CVE-2021-44228] [critical] http://target/",
        "evidence_quotes": ["[nuclei] [CVE-2021-44228] [critical] http://target/"],
        "raw_refs": [{"file": "nuclei_it1.txt", "locator": {"line_start": 5, "line_end": 5}}],
        # No reproduction_steps → should downgrade
    }
    result = apply_evidence_gate(finding)
    assert result["confidence_label"] == "LEAD", \
        f"Signature hit should NOT be CONFIRMED without reproduction_steps, got {result['confidence_label']}"
    assert "MISSING_REPRODUCTION_STEPS" in result.get("downgrade_reason", "")
    print("[PASS] test_signature_hit_not_auto_confirmed")


def test_signature_hit_with_proof_stays_confirmed():
    """Signature hit with full evidence → stays CONFIRMED."""
    finding = {
        "title": "SQL Injection confirmed",
        "confidence_label": "CONFIRMED",
        "evidence_snippet": "Parameter 'id' is vulnerable. Type: boolean-based blind",
        "evidence_quotes": ["Parameter 'id' is vulnerable. Type: boolean-based blind"],
        "raw_refs": [{"file": "sqlmap_it2.txt", "locator": {"line_start": 45, "line_end": 47}}],
        "reproduction_steps": "sqlmap -u 'http://target/page?id=1' --batch --level=3",
    }
    result = apply_evidence_gate(finding)
    assert result["confidence_label"] == "CONFIRMED", \
        f"Finding with full evidence should stay CONFIRMED, got {result['confidence_label']}"
    assert "downgrade_reason" not in result
    print("[PASS] test_signature_hit_with_proof_stays_confirmed")


# ---------------------------------------------------------------------------
# Test 3: LEAD confidence tier
# ---------------------------------------------------------------------------
def test_lead_passes_validation():
    """LEAD findings pass contract validation with minimal requirements."""
    finding = {
        "title": "Possible open redirect on /callback endpoint",
        "confidence_label": "LEAD",
    }
    ok, reason = validate_finding_contract(finding)
    assert ok, f"LEAD finding should pass validation, got: {reason}"
    assert reason == "OK_LEAD"
    print("[PASS] test_lead_passes_validation")


def test_lead_not_gated():
    """LEAD findings are NOT auto-downgraded (they're already minimal)."""
    finding = {
        "title": "Suspicious redirect behavior",
        "confidence_label": "LEAD",
    }
    result = apply_evidence_gate(finding)
    assert result["confidence_label"] == "LEAD"
    assert "downgrade_reason" not in result
    print("[PASS] test_lead_not_gated")


# ---------------------------------------------------------------------------
# Test 4: LIKELY with evidence stays LIKELY
# ---------------------------------------------------------------------------
def test_likely_with_evidence_stays():
    """LIKELY finding with snippet + path stays LIKELY (no reproduction_steps needed)."""
    finding = {
        "title": "Missing HttpOnly flag on session cookie",
        "confidence_label": "LIKELY",
        "evidence_snippet": "Set-Cookie: PHPSESSID=abc123; path=/",
        "evidence_quotes": ["Set-Cookie: PHPSESSID=abc123; path=/"],
        "raw_refs": [{"file": "curl_it1.txt", "locator": {"line_start": 12, "line_end": 12}}],
    }
    result = apply_evidence_gate(finding)
    assert result["confidence_label"] == "LIKELY", \
        f"LIKELY with evidence should stay LIKELY, got {result['confidence_label']}"
    print("[PASS] test_likely_with_evidence_stays")


# ---------------------------------------------------------------------------
# Test 5: Decision artifacts save correctly
# ---------------------------------------------------------------------------
def test_decision_artifacts():
    """Decision artifacts are saved with correct schema."""
    from core.decision_artifacts import save_planning_hypotheses, save_decision_record
    
    with tempfile.TemporaryDirectory() as tmpdir:
        # Test hypotheses
        hyp_path = save_planning_hypotheses(
            tmpdir, iteration=1,
            hypotheses=[{
                "hypothesis": "Target may have SQLi on /search",
                "rationale": "Observed form action in discovery",
                "referenced_evidence_ids": ["obs-abc123"],
                "confidence": "MEDIUM",
            }],
        )
        assert hyp_path is not None
        with open(hyp_path) as f:
            data = json.load(f)
        assert data["artifact_type"] == "planning_hypotheses"
        assert data["policy_note"].startswith("ADVISORY")
        assert len(data["hypotheses"]) == 1
        
        # Test decision record
        dec_path = save_decision_record(
            tmpdir, iteration=1,
            next_actions=[{
                "action": "Run sqlmap on /search?q=",
                "tool": "sqlmap",
                "justification": "Form detected with text input",
                "referenced_evidence_ids": ["obs-abc123"],
            }],
            budget={"max_requests": 100, "remaining": 80},
        )
        assert dec_path is not None
        with open(dec_path) as f:
            data = json.load(f)
        assert data["artifact_type"] == "decision_record"
        assert len(data["next_actions"]) == 1
        
    print("[PASS] test_decision_artifacts")


# ---------------------------------------------------------------------------
# Test 6: Invalid confidence is rejected
# ---------------------------------------------------------------------------
def test_invalid_confidence_rejected():
    """Findings with invalid confidence labels are rejected."""
    finding = {
        "title": "Something suspicious",
        "confidence_label": "DEFINITE",  # Not in taxonomy
    }
    ok, reason = validate_finding_contract(finding)
    assert not ok, "Invalid confidence should be rejected"
    assert reason == "MISSING_CONFIDENCE"
    print("[PASS] test_invalid_confidence_rejected")


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------
def main():
    print("=" * 60)
    print("  Zero Hallucination Gate Tests")
    print("=" * 60)
    
    tests = [
        test_c8_gate_missing_snippet,
        test_c8_gate_missing_path,
        test_signature_hit_not_auto_confirmed,
        test_signature_hit_with_proof_stays_confirmed,
        test_lead_passes_validation,
        test_lead_not_gated,
        test_likely_with_evidence_stays,
        test_decision_artifacts,
        test_invalid_confidence_rejected,
    ]
    
    passed = 0
    failed = 0
    for test in tests:
        try:
            test()
            passed += 1
        except Exception as e:
            print(f"[FAIL] {test.__name__}: {e}")
            import traceback
            traceback.print_exc()
            failed += 1
    
    print()
    print("=" * 60)
    print(f"  Results: {passed} passed, {failed} failed")
    print("=" * 60)
    
    if failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
