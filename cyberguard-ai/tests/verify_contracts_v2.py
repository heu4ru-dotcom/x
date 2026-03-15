import json
import logging
import os
import sys

# Ensure root directory is in sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.evidence_contract import normalize_evidence
from core.finding_contract import normalize_finding

# Configure logging to capture warnings
logging.basicConfig(level=logging.WARNING)
logger = logging.getLogger("tests")

def test_normalize_evidence():
    print("\n--- Testing normalize_evidence ---")
    
    # 1. Perfectly valid record
    valid_ev = {
        "task_id": "T1",
        "tool": "nmap",
        "phase": "RT0",
        "stdout": "ports open",
        "stderr": "",
        "exit_code": 0,
        "success": True,
        "ts": "2026-03-10T12:00:00",
        "filename": "nmap_it0.txt",
        "execution_id": "exec_1"
    }
    norm = normalize_evidence(valid_ev)
    assert norm["task_id"] == "T1"
    assert norm["success"] is True
    print("[OK] Valid record preserved")

    # 2. Malformed record with aliases and missing fields
    malformed_ev = {
        "tool": "curl",
        "timestamp": "2026-03-10T15:00:00",
        "file": "root.html",
        "stdout": "<html></html>"
    }
    norm = normalize_evidence(malformed_ev)
    assert norm["ts"] == "2026-03-10T15:00:00"
    assert norm["filename"] == "root.html"
    assert norm["task_id"] == "task_unknown"
    assert norm["exit_code"] == 0
    assert norm["success"] is False
    print("[OK] Aliases and fallbacks applied correctly")

def test_normalize_finding():
    print("\n--- Testing normalize_finding ---")
    
    # 1. Minimal finding
    minimal_f = {
        "title": "Exposure of sensitive info"
    }
    norm = normalize_finding(minimal_f)
    assert norm["title"] == "Exposure of sensitive info"
    assert norm["type"] == "Exposure of sensitive info"
    assert norm["severity"] == "info"
    assert norm["confidence"] == "LEAD"
    assert norm["reproduction_steps"] == "Not yet provided"
    assert norm["remediation"] == "Not yet provided"
    print("[OK] Minimal finding normalized with placeholders")

    # 2. Legacy finding with raw_refs
    legacy_f = {
        "title": "SQLi in login",
        "raw_refs": [{"file_path": "sqlmap_it1.txt", "line_start": 10}]
    }
    norm = normalize_finding(legacy_f)
    assert len(norm["evidence_refs"]) == 1
    assert norm["evidence_refs"][0]["file"] == "sqlmap_it1.txt"
    assert norm["evidence_refs"][0]["locator"]["line_start"] == 10
    print("[OK] Legacy refs mapped to evidence_refs")

def test_mixed_batch():
    print("\n--- Testing mixed malformed batch ---")
    batch = [
        {"title": "Valid Finding", "severity": "high", "confidence": "confirmed"},
        {"foo": "bar"}, # totally malformed
        {"title": "Partial", "type": "injection"}
    ]
    
    normalized_batch = []
    for item in batch:
        try:
            normalized_batch.append(normalize_finding(item))
        except Exception as e:
            print(f"FAILED to normalize: {item} - {e}")
    
    assert len(normalized_batch) == 3
    assert normalized_batch[1]["title"] == "Untitled Finding"
    assert normalized_batch[2]["type"] == "injection"
    print("[OK] Mixed batch handled without crash")

if __name__ == "__main__":
    test_normalize_evidence()
    test_normalize_finding()
    test_mixed_batch()
    print("\nALL CONTRACT VERIFICATION TESTS PASSED [OK]")
