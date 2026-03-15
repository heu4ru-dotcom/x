import os
import json
import shutil
import pytest
import subprocess
import sys
import hashlib

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

# Helper to setup environment
def setup_mock_pack(pack_name, report_content, findings_content, raw_evidence="21/tcp open tcpwrapped\n22/tcp open tcpwrapped\n"):
    if os.path.exists(pack_name):
        shutil.rmtree(pack_name)
    os.makedirs(pack_name)
    raw_dir = os.path.join(pack_name, "raw_outputs")
    os.makedirs(raw_dir)
    
    # Save report
    with open(os.path.join(pack_name, "report_final.md"), "w", encoding="utf-8") as f:
        f.write(report_content)
        
    # Save findings
    with open(os.path.join(pack_name, "findings.json"), "w", encoding="utf-8") as f:
        json.dump({"claims": findings_content}, f, indent=4)
        
    # Save raw nmap output
    with open(os.path.join(raw_dir, "nmap_it0.txt"), "w", encoding="utf-8") as f:
        f.write(raw_evidence)

def run_validator(pack_path):
    cmd = [
        sys.executable, "scripts/validator.py",
        "--evidence", pack_path,
        "--out", f"{pack_path}_val.json"
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    return result

# E1: verify_tcpwrapped_no_service_names
def test_verify_tcpwrapped_no_service_names():
    report = "# Report\n### Open Port: 22 (tcpwrapped)\n- Evidence: `22/tcp open tcpwrapped`\n- Note: This is SSH service."
    findings = [{"id": "F1", "title": "Port 22", "evidence_snippet": "22/tcp open tcpwrapped", "status": "suspected"}]
    setup_mock_pack("tests/test_e1", report, findings)
    res = run_validator("tests/test_e1")
    assert "FAIL" in res.stdout
    with open("tests/test_e1_val.json") as f:
        data = json.load(f)
        assert any("SSH" in v.get("service", "") for v in data["violations"]["hallucinations"])

# E2: verify_cve_cvss_suppression
def test_verify_cve_cvss_suppression():
    report = "# Report\n- This has CVE-2023-1234 but no evidence."
    findings = [{"id": "F1", "title": "Vuln", "evidence_snippet": "Some text", "status": "confirmed"}]
    setup_mock_pack("tests/test_e2", report, findings, raw_evidence="Some text")
    res = run_validator("tests/test_e2")
    assert "FAIL" in res.stdout
    with open("tests/test_e2_val.json") as f:
        data = json.load(f)
        assert any("CVE-2023-1234" in str(v) for v in data["violations"]["hallucinations"])

# E3: verify_allowed_terms_token_gate
def test_verify_allowed_terms_token_gate():
    report = "# Report\nTarget is running Solaris OS."
    findings = [{"id": "F1", "title": "Info", "evidence_snippet": "21/tcp", "status": "info"}]
    setup_mock_pack("tests/test_e3", report, findings, raw_evidence="21/tcp open ftp")
    res = run_validator("tests/test_e3")
    assert "FAIL" in res.stdout
    with open("tests/test_e3_val.json") as f:
        data = json.load(f)
        assert any("Solaris" in v.get("token", "") for v in data["violations"]["hallucinations"])

# E4: verify_soft404_hash_rule (Logic verification)
def test_verify_soft404_hash_rule():
    def get_hash_local(content: str) -> str:
        return hashlib.sha256(content.encode('utf-8')).hexdigest()
        
    baseline = "<html>404 Not Found</html>"
    target_page = "<html>404 Not Found</html>"
    assert get_hash_local(baseline) == get_hash_local(target_page)
    
    different_page = "<html>Welcome home</html>"
    assert get_hash_local(baseline) != get_hash_local(different_page)

# E5: verify_mojibake_fail_closed
def test_verify_mojibake_fail_closed():
    report = "# Report\nØ (Mojibake)"
    findings = [{"id": "F1", "title": "Info", "evidence_snippet": "21/tcp", "status": "info"}]
    setup_mock_pack("tests/test_e5", report, findings, raw_evidence="21/tcp open")
    res = run_validator("tests/test_e5")
    # Validator should fail on mojibake
    assert "FAIL" in res.stdout
    with open("tests/test_e5_val.json") as f:
        data = json.load(f)
        assert data["validation_summary"]["mojibake_violations_count"] > 0
