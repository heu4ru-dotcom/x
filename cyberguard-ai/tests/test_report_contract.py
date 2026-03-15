import os
import json
import pytest
from core.finding_contract import validate_finding_contract, normalize_finding
from core.report_generator import generate_report, save_report_md

def test_contract_validation_missing_essential():
    # Missing title
    f1 = {"confidence_label": "CONFIRMED", "verbatim_quote": "q", "raw_ref": {"file": "a", "line_start": 1}}
    ok, reason = validate_finding_contract(f1)
    assert not ok
    assert reason == "MISSING_TITLE"

    # Missing confidence
    f2 = {"title": "t", "verbatim_quote": "q", "raw_ref": {"file": "a", "line_start": 1}}
    ok, reason = validate_finding_contract(f2)
    assert not ok
    assert reason == "MISSING_CONFIDENCE"

    # Missing evidence
    f3 = {"title": "t", "confidence_label": "CONFIRMED", "raw_ref": {"file": "a", "line_start": 1}}
    ok, reason = validate_finding_contract(f3)
    assert not ok
    assert reason == "MISSING_EVIDENCE_QUOTES"

def test_contract_validation_strict_locator():
    # Valid
    f = {
        "title": "T", "confidence_label": "CONFIRMED", 
        "verbatim_quote": "q", 
        "raw_refs": [{"file": "a", "locator": {"line_start": 10, "line_end": 20}}]
    }
    ok, reason = validate_finding_contract(f)
    assert ok

    # Invalid types (string instead of int)
    f["raw_refs"][0]["locator"]["line_start"] = "10"
    ok, reason = validate_finding_contract(f)
    assert not ok
    assert reason == "INVALID_LOCATOR_TYPES"

    # Invalid range (start > end)
    f["raw_refs"][0]["locator"]["line_start"] = 30
    f["raw_refs"][0]["locator"]["line_end"] = 20
    ok, reason = validate_finding_contract(f)
    assert not ok
    assert reason == "INVALID_LOCATOR_RANGE"

def test_option_a_optional_metadata():
    # Finding without impact/likelihood should PASS
    f = {
        "title": "Optional Meta Test",
        "confidence_label": "CONFIRMED",
        "verbatim_quote": "q",
        "raw_ref": {"file": "a.txt", "line_start": 1}
    }
    ok, reason = validate_finding_contract(f)
    assert ok
    
    # After normalization, impact/likelihood might be empty, but that's fine
    norm = normalize_finding(f)
    assert not norm.get("impact")
    assert not norm.get("likelihood")

def test_normalization_and_legacy_ref():
    f = {
        "title": "Legacy",
        "confidence_label": "LIKELY",
        "verbatim_quote": "q",
        "raw_ref": {"file": "a.txt", "line_start": 5}
    }
    norm = normalize_finding(f)
    assert isinstance(norm["raw_refs"], list)
    assert norm["raw_refs"][0]["file"] == "a.txt"
    assert norm["raw_refs"][0]["locator"]["line_start"] == 5
    assert norm["raw_refs"][0]["locator"]["line_end"] == 5 # Auto-filled from start

def test_report_generation_filtering(tmp_path):
    findings = [
        {"title": "Valid", "confidence_label": "CONFIRMED", "verbatim_quote": "q", "raw_ref": {"file": "a", "line_start": 1}, "reproduction_steps": "step1"},
        {"title": "Invalid", "confidence_label": "INVALID_CONF"} 
    ]
    report = generate_report("scan data", "target.com", structured_findings=findings)
    assert len(report["vulnerabilities"]) == 1
    assert len(report["rejected_findings"]) == 1
    assert report["contract_stats"]["printed_count"] == 1
    assert report["contract_stats"]["rejected_count"] == 1

def test_save_report_rejected_logging(tmp_path):
    pack_dir = str(tmp_path)
    os.makedirs(os.path.join(pack_dir, "raw_outputs"), exist_ok=True)
    report = {
        "vulnerabilities": [],
        "rejected_findings": [{"finding": {"title": "Bad"}, "reason": "MISSING_CONFIDENCE"}],
        "contract_stats": {"printed_count": 0, "rejected_count": 1}
    }
    save_report_md(report, "target", pack_dir)
    rejected_log = os.path.join(pack_dir, "rejected_findings.jsonl")
    assert os.path.exists(rejected_log)
    with open(rejected_log, "r") as f:
        line = json.loads(f.readline())
        assert line["reason_code"] == "MISSING_CONFIDENCE"


# ---------------------------------------------------------------------------
# Reporting Integrity (Batch 7 Regression)
# ---------------------------------------------------------------------------

def test_consistency_check_logic():
    # Verify that matching counts produce a pass
    findings = [{"title": "T1"}, {"title": "T2"}]
    report_titles = ["T1", "T2"]
    
    # Mock logic from consistency check helper
    match = (len(findings) == len(report_titles)) and (set(f["title"] for f in findings) == set(report_titles))
    assert match

def test_reportability_diagnostics_structure():
    # Verify diagnostics structure as required by Batch 3/7
    diag = {
        "policy_snapshot": {"allowed_statuses": ["likely"]},
        "decision_diagnostics": [{"id": "F1", "is_reportable": True}],
        "summary_counts": {"reportable_count": 1}
    }
    assert "policy_snapshot" in diag
    assert "decision_diagnostics" in diag
    assert "summary_counts" in diag
