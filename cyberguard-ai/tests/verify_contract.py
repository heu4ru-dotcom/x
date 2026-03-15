import sys
import os
import json
import hashlib
import shutil
import subprocess
from unittest.mock import MagicMock, patch

# Add project root
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from ui import pipeline_bridge

def verify_signature(data):
    sig = data.get("contract_sha256")
    payload = data.copy()
    payload.pop("contract_sha256", None)
    canonical = json.dumps(
        payload, 
        sort_keys=True, 
        separators=(',', ':'), 
        ensure_ascii=False
    ).encode('utf-8')
    computed = hashlib.sha256(canonical).hexdigest()
    return computed == sig

def test_contract_e2e():
    print("\n=== TEST 1: Success Scenario (E2E) ===")
    target = "kf.iq"
    
    # Run scan
    cmd = [sys.executable, "scripts/run_evidence_scan.py", "--target", target]
    result = subprocess.run(cmd, capture_output=True, text=True, cwd=os.getcwd())
    
    # Extract JSON
    json_line = next((line for line in result.stdout.splitlines() if line.startswith("SCAN_RESULT_JSON:")), None)
    if not json_line:
        print("FAIL: SCAN_RESULT_JSON not found in stdout.")
        return
        
    contract_data = json.loads(json_line.split(":", 1)[1].strip())
    print(f"Captured Version: {contract_data.get('contract_version')}")
    print(f"Captured Status: {contract_data.get('status')}")
    
    # Verify Signature
    if verify_signature(contract_data):
        print("PASS: Signature Valid.")
    else:
        print("FAIL: Signature Invalid.")
        
    # Verify File Integrity
    pack_path = contract_data.get("pack_path_abs")
    file_path = os.path.join(pack_path, "scan_result.json")
    if os.path.exists(file_path):
        with open(file_path, 'r', encoding='utf-8') as f:
            file_data = json.load(f)
        
        if file_data == contract_data:
            print("PASS: File matches stdout.")
        else:
            print("FAIL: File divergence.")
    else:
        print("FAIL: scan_result.json artifact missing.")
        
    print("\n=== TEST 2: Tampering Scenario ===")
    # Tamper with file
    with open(file_path, 'r', encoding='utf-8') as f:
        tampered_data = json.load(f)
    
    tampered_data["status"] = "failed" # Malicious change without updating sig
    # We DO NOT update the signature
    
    if pipeline_bridge.verify_contract(tampered_data):
        print("FAIL: Tampered contract accepted.")
    else:
        print("PASS: Tampered contract rejected.")

def test_docker_failure_logic():
    print("\n=== TEST 3: Docker Failure Logic (Mocked) ===")
    # We can't easily mock the subprocess of the script from here without complex setup.
    # But we can verify the bridge fails closed if status is failed.
    
    mock_failed_result = {
        "contract_version": "cg.contract.scan.v1",
        "status": "failed",
        "failure_reason": "Docker unavailable",
        # Valid signature for this failed state
    }
    # Sign it manually
    canonical = json.dumps(mock_failed_result, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    mock_failed_result["contract_sha256"] = hashlib.sha256(canonical).hexdigest()
    
    # Run bridge logic
    with patch("ui.pipeline_bridge.subprocess.Popen") as mock_popen:
        process = MagicMock()
        process.stdout = [f"SCAN_RESULT_JSON: {json.dumps(mock_failed_result)}\n"]
        process.wait.return_value = None
        process.returncode = 1
        mock_popen.return_value = process
        
        bridge_result = pipeline_bridge.run_cli_scan("kf.iq", on_log=lambda x: None)
        
        if bridge_result["pack_path"] is None:
            print("PASS: Bridge fails closed on signed failure status.")
        else:
            print("FAIL: Bridge accepted failed status.")

if __name__ == "__main__":
    test_contract_e2e()
    test_docker_failure_logic()
