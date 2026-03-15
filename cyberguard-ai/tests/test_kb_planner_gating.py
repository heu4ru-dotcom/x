import os
import json
import shutil
import pytest
import sys
import subprocess

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from scripts.validator import run_validation

def setup_test_pack(pack_path, report_content, kb_hits=None, raw_evidence="22/tcp open tcpwrapped"):
    if os.path.exists(pack_path):
        shutil.rmtree(pack_path)
    os.makedirs(pack_path)
    os.makedirs(os.path.join(pack_path, "raw_outputs"))
    os.makedirs(os.path.join(pack_path, "planning"))
    
    # Save report
    with open(os.path.join(pack_path, "report_final.md"), "w", encoding="utf-8") as f:
        f.write(report_content)
        
    # Save findings (empty or minimal)
    with open(os.path.join(pack_path, "findings.json"), "w", encoding="utf-8") as f:
        json.dump({"claims": []}, f)
        
    # Save raw evidence
    with open(os.path.join(pack_path, "raw_outputs", "nmap_it0.txt"), "w", encoding="utf-8") as f:
        f.write(raw_evidence)
        
    # Save KB hits (M7)
    if kb_hits:
        with open(os.path.join(pack_path, "planning", "kb_hits_it0.json"), "w", encoding="utf-8") as f:
            json.dump(kb_hits, f)

def run_validator_local(pack_path):
    out_file = f"{pack_path}_val.json"
    cmd = [
        sys.executable, "scripts/validator.py",
        "--evidence", pack_path,
        "--out", out_file
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
    return result, out_file

# 1. Service Leak Test: KB says SSH, report shouldn't if port is tcpwrapped
def test_kb_service_leak_gate():
    pack = "tests/test_kb_leak_service"
    report = "# Report\nThis target has an SSH service running."
    kb_hits = [{"content": "Port 22 is commonly used for SSH."}]
    setup_test_pack(pack, report, kb_hits=kb_hits)
    
    res, out = run_validator_local(pack)
    assert "FAIL" in res.stdout
    with open(out, 'r') as f:
        data = json.load(f)
        assert any("KB-Leak" in v["reason"] and "SSH" in v["token"] for v in data["violations"]["hallucinations"])

# 2. CVSS Leak Test: KB has CVE, report shouldn't without evidence
def test_kb_cvss_leak_gate():
    pack = "tests/test_kb_leak_cvss"
    report = "# Report\nFound CVE-2023-1234 vulnerability."
    kb_hits = [{"content": "Product X has known vulnerability CVE-2023-1234 (CVSS 9.8)."}]
    setup_test_pack(pack, report, kb_hits=kb_hits)
    
    res, out = run_validator_local(pack)
    assert "FAIL" in res.stdout
    with open(out, 'r') as f:
        data = json.load(f)
        # Note: CVSS suppression (C4) might catch this first, but KB-Leak (C7) is an extra gate
        assert any("CVE-2023-1234" in str(v) for v in data["violations"]["hallucinations"])

# 3. Isolation Test: Planning data exists but does NOT cause leak if report is clean
def test_kb_isolation_success():
    pack = "tests/test_kb_isolation_ok"
    # Report is generic, even if KB had "SecretProduct"
    report = "# Report\nTarget port 22 is open."
    kb_hits = [{"content": "Port 22 might be SecretProduct V5."}]
    setup_test_pack(pack, report, kb_hits=kb_hits)
    
    res, out = run_validator_local(pack)
    assert "PASS" in res.stdout

# 4. Mojibake Test: KB-leak gate must handle non-UTF8 safely
def test_kb_mojibake_encoding_safety():
    pack = "tests/test_kb_mojibake"
    # Mojibake in KB hit
    report = "# Report\nTest"
    kb_hits = [{"content": "Ø (Mojibake content)"}]
    setup_test_pack(pack, report, kb_hits=kb_hits)
    
    res, out = run_validator_local(pack)
    # Even if KB hit has mojibake, if report is clean and validator handles it, it's ok
    # unless THE REPORT has mojibake (B5)
    assert "PASS" in res.stdout
