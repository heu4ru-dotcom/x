import os
import sys
import json
from pathlib import Path

# Add project root to path
sys.path.append(str(Path(__file__).parent.parent))

from core.tools import SecurityTool
from core.output_utils import create_output_writer
from runtimes.docker_runtime import get_docker_runtime

def verify_m1():
    print("=== M1 Verification: Unified Tool Execution ===")
    
    # 1. Setup
    runtime = get_docker_runtime()
    writer = create_output_writer("tests/m1_evidence_pack")
    tool = SecurityTool(runtime)
    
    # 2. Execute a simple command (curl)
    print("[+] Executing curl...")
    command = "curl -I https://google.com"
    result = tool.run(command, "curl")
    
    # 3. Persist
    print("[+] Persisting output...")
    writer.save_tool_output(result, "recon")
    
    # 4. Assertions
    print("[+] Running assertions...")
    
    # Check Meta
    meta = result.get("metadata", {})
    required_fields = ["tool", "command", "exit_code", "duration_sec", "timed_out", "stdout_len", "stderr_len"]
    for field in required_fields:
        if field not in meta:
            print(f"[-] FAIL: Missing metadata field: {field}")
            sys.exit(1)
        else:
            print(f"  [v] Metadata field present: {field} = {meta[field]}")
            
    # Check Files
    stdout_path = os.path.join("tests/m1_evidence_pack", "raw_outputs", "curl_recon_stdout.txt")
    details_path = os.path.join("tests/m1_evidence_pack", "docker_execution_details.json")
    
    if not os.path.exists(stdout_path):
        print(f"[-] FAIL: Stdout file not found: {stdout_path}")
        sys.exit(1)
    
    if not os.path.exists(details_path):
        print(f"[-] FAIL: Execution details JSON not found: {details_path}")
        sys.exit(1)
        
    with open(details_path, "r") as f:
        details = json.load(f)
        if not isinstance(details, list) or len(details) == 0:
            print("[-] FAIL: Execution details JSON is invalid or empty")
            sys.exit(1)
        print(f"  [v] Execution details JSON valid (Count: {len(details)})")

    print("\n=== M1 VERIFICATION: PASS ===")

if __name__ == "__main__":
    verify_m1()
