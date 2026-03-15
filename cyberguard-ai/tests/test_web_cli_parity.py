import pytest
import os
import json
import shutil
from fastapi.testclient import TestClient
from ui.web.app import app
from storage import get_db

client = TestClient(app)

from unittest.mock import patch, MagicMock

@patch("ui.web.app.run_scan_workflow")
def test_target_validation(mock_workflow):
    """T1: target injection is rejected (R4)."""
    # Injection attempt
    response = client.post("/api/scan", json={"target": "-oX hack.xml example.com"})
    assert response.status_code == 400
    assert "Invalid target" in response.json()["detail"]
    
    # Valid domain
    response = client.post("/api/scan", json={"target": "127.0.0.1"})
    assert response.status_code == 200
    assert response.json()["state"] == "queued"

@patch("ui.pipeline_bridge.subprocess.run")
def test_fail_closed_logic(mock_run):
    """T2: if validator says FAIL, report is blocked (R1, R9, R10)."""
    db = get_db()
    session_id = db.create_session("localhost")
    
    # Mocking validator output as FAIL
    pack_path = "evidence_packs/test_fail"
    os.makedirs(pack_path, exist_ok=True)
    out_file = os.path.join(pack_path, "validator_output.json")
    
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump({
            "validation_summary": {"all_pass": False},
            "violations": {"hallucinations": [{"token": "SSH"}]}
        }, f)
        
    # Simulate DB state after a failed validation
    db.update_session(session_id, pack_path=pack_path, validator_all_pass=False, status="validated_fail")
    
    # Check status endpoint (R10)
    response = client.get(f"/api/scan/{session_id}")
    data = response.json()
    assert data["state"] == "validated_fail"
    assert "validator_summary" in data
    
    # Check report endpoint (R10) - Should be 403
    response = client.get(f"/api/scan/{session_id}/report")
    assert response.status_code == 403
    assert "blocked" in response.json()["detail"]

def test_pass_path_logic():
    """T3: if validator says PASS, report is accessible (R10)."""
    db = get_db()
    session_id = db.create_session("localhost")
    
    pack_path = "evidence_packs/test_pass"
    os.makedirs(pack_path, exist_ok=True)
    report_file = os.path.join(pack_path, "report_final.md")
    with open(report_file, "w", encoding="utf-8") as f:
        f.write("# Validated Report")
        
    db.update_session(session_id, pack_path=pack_path, validator_all_pass=True, status="validated_pass")
    db.save_report(session_id, report_file, "# Validated Report")
    
    # Check report access
    response = client.get(f"/api/scan/{session_id}/report")
    assert response.status_code == 200
    assert response.json()["markdown"] == "# Validated Report"

def test_canonical_evidence_aliases():
    """T4: canonical evidence aliases exist (R6)."""
    from core.evidence_collector import EvidenceCollector
    collector = EvidenceCollector()
    
    # Create mock raw outputs
    raw_dir = os.path.join(collector.pack_path, "raw_outputs")
    os.makedirs(raw_dir, exist_ok=True)
    
    with open(os.path.join(raw_dir, "curl_head_raw_it0.txt"), "w") as f: f.write("Headers")
    with open(os.path.join(raw_dir, "curl_get_root_raw_it0.txt"), "w") as f: f.write("Home")
    with open(os.path.join(raw_dir, "curl_get_baseline_404_raw_it0.txt"), "w") as f: f.write("404")
    
    # Run alias creation
    collector.create_canonical_aliases()
    
    # Assert aliases exist
    assert os.path.exists(os.path.join(raw_dir, "curl_headers_it0.txt"))
    assert os.path.exists(os.path.join(raw_dir, "home_it0.html"))
    assert os.path.exists(os.path.join(raw_dir, "baseline_404_it0.html"))
    
    # Cleanup mock pack
    shutil.rmtree(collector.pack_path)
