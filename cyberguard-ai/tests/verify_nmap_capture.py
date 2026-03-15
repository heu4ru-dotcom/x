import os
import sys
import json
from pathlib import Path

# Add project root to path
sys.path.append(str(Path(__file__).parent.parent))

from core.tools import get_nmap
from core.output_utils import create_output_writer

def verify_nmap_capture():
    print("=== Nmap Output Capture Verification ===")
    
    nmap = get_nmap()
    writer = create_output_writer("tests/nmap_capture_test")
    
    # 1. Basic Echo Test
    print("[+] Running echo 'CyberGuard Test'...")
    res_echo = nmap.run("echo 'CyberGuard Test'", "echo")
    print(f"  [v] Echo Result: Exit {res_echo['metadata']['exit_code']}, Stdout: '{res_echo['metadata']['stdout'].strip()}'")

    # 2. Nmap Availability Test
    print("[+] Running nmap --version...")
    res_ver = nmap.run("nmap --version", "nmap")
    print(f"  [v] Nmap Version: {res_ver['metadata']['stdout'].splitlines()[0] if res_ver['metadata']['stdout'] else 'NOT FOUND'}")

    # 3. Nmap Localhost Test
    print("[+] Running nmap 127.0.0.1...")
    res_local = nmap.run("nmap 127.0.0.1", "nmap")
    print(f"  [v] Local Scan: Exit {res_local['metadata']['exit_code']}, Stdout Len: {len(res_local['metadata']['stdout'])}")

    # 4. Nmap Remote Test
    target = "kf.iq"
    print(f"[+] Running nmap -v {target}...")
    result = nmap.scan(target, "-v")
    
    # Persist for inspection
    writer.save_tool_output(result, "validation")
    
    meta = result.get("metadata", {})
    stdout = meta.get("stdout", "")
    exit_code = meta.get("exit_code", -1)
    
    print(f"[+] Result: Exit {exit_code}, Stdout Len: {len(stdout)}")
    
    if exit_code == 0 and len(stdout) > 0:
        print("  [v] PASS: Nmap output captured successfully.")
    elif meta.get("invariant_violation"):
        print("  [-] FAIL: Docker Invariant Violation triggered.")
        sys.exit(1)
    else:
        print("  [-] FAIL: Nmap output empty or scan failed.")
        print(f"  ERROR: {result.get('error')}")
        sys.exit(1)

if __name__ == "__main__":
    verify_nmap_capture()
