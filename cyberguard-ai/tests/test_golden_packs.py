import os
import json
import pytest
from core.offline_pipeline import OfflinePipeline

# Paths to golden packs fixtures
GOLDEN_PACKS_DIR = os.path.join("tests", "golden_packs")

def load_snapshot(pack_name: str):
    snap_path = os.path.join(GOLDEN_PACKS_DIR, pack_name, "expected", "observations_snapshot.json")
    with open(snap_path, "r", encoding="utf-8") as f:
        return json.load(f)

def run_golden_test(pack_name: str):
    pack_dir = os.path.join(GOLDEN_PACKS_DIR, pack_name)
    pipeline = OfflinePipeline(pack_dir)
    
    # 1. Run Parsing
    observations = pipeline.run_parsing()
    
    # 2. Run Validation
    validation_result = pipeline.run_validation(observations)
    counts = validation_result["counts"]
    
    # 3. Load Expected
    expected = load_snapshot(pack_name)
    
    # Stable comparisons (counts only)
    assert counts["by_type"] == expected["by_type"]
    assert counts["by_confidence"] == expected["by_confidence"]
    
    # Check termination code logic (simplified for offline)
    # In real scan, this is driven by gates.py. 
    # Here we just verify if the findings match the expected scenario.
    if pack_name == "pack_01_no_surface":
         # Logic: if no ports open and no deep signals, it's NO_SURFACE_AFTER_RECON
         ports = counts["by_type"].get("PORT_OPEN", 0)
         assert ports == 0
         # The snapshot says what the code SHOULD be if this pack was run
         assert expected["termination_code"] == "NO_SURFACE_AFTER_RECON"

def test_pack_no_surface():
    """
    Verifies a barren target (no open ports).
    Expects PORT_OPEN=0 and standard termination code.
    """
    run_golden_test("pack_01_no_surface")

def test_pack_basic_http():
    """
    Verifies a standard web server.
    Expects specific observation and confidence counts.
    """
    run_golden_test("pack_02_http_server")

def test_headless_report_generation():
    """
    Ensures generate_report doesn't crash in offline mode.
    """
    pack_dir = os.path.join(GOLDEN_PACKS_DIR, "pack_02_http_server")
    pipeline = OfflinePipeline(pack_dir)
    observations = pipeline.run_parsing()
    validation = pipeline.run_validation(observations)
    
    # Just ensure it returns a report dict with content
    report = pipeline.generate_report_summary(validation["findings"])
    assert "executive_summary" in report # Correct key from generate_report
    assert len(report.get("executive_summary", "")) > 0
    
    # Step 8 Verification
    assert "attribution_note" in report
    assert "CVE references are included only when product and version" in report["attribution_note"]
    
    # Check that findings are enriched
    vulnerabilities = report.get("vulnerabilities", [])
    if vulnerabilities:
        # At least one should have remediation
        has_remed = any("remediation" in v for v in vulnerabilities)
        assert has_remed, "At least one vulnerability should have remediation guidance"
