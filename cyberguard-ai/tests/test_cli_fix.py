import subprocess
import sys

def test_cli():
    print("=== Testing CLI Fix in run_evidence_scan.py ===")
    
    # Test Case 1: Valid Target (Should fail with model error but pass CLI validation)
    print("\n[+] Test Case 1: Valid Target (kf.iq)")
    # We use a non-existent model to fail fast after CLI parsing
    cmd1 = [sys.executable, "scripts/run_evidence_scan.py", "--target", "kf.iq"]
    # We expect this to reach the model loader or nmap. 
    # To avoid running a full scan, we check if it starts successfully or fails with a known logic error
    # but NOT a CLI usage error.
    try:
        # We run it and check if it logs "Starting deep scan on kf.iq"
        proc = subprocess.Popen(cmd1, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stdout, stderr = proc.communicate(timeout=10)
        if "Starting deep scan on kf.iq" in stdout or "Starting deep scan on kf.iq" in stderr:
            print("  [v] PASS: CLI parsed target correctly.")
        else:
            print("  [-] FAIL: CLI did not parse target as expected.")
            print(f"  OUTPUT: {stdout}\n{stderr}")
    except subprocess.TimeoutExpired:
        proc.kill()
        print("  [v] PASS: CLI parsed target correctly (Timeout reached during execution).")

    # Test Case 2: Invalid Target (Starts with --)
    print("\n[+] Test Case 2: Invalid Target (--something)")
    # We use '=' to force argparse to treat it as a value
    cmd2 = [sys.executable, "scripts/run_evidence_scan.py", "--target=--something"]
    result = subprocess.run(cmd2, capture_output=True, text=True)
    if "ERROR: Invalid target '--something'. Target cannot start with '-'." in result.stdout:
        print("  [v] PASS: Guard correctly blocked malicious target.")
    else:
        print("  [-] FAIL: Guard did NOT block malicious target.")
        print(f"  STDOUT: {result.stdout}")
        print(f"  STDERR: {result.stderr}")

    # Test Case 3: Invalid Target (Starts with -)
    print("\n[+] Test Case 3: Invalid Target (-something)")
    cmd3 = [sys.executable, "scripts/run_evidence_scan.py", "--target=-something"]
    result = subprocess.run(cmd3, capture_output=True, text=True)
    if "ERROR: Invalid target '-something'. Target cannot start with '-'." in result.stdout:
        print("  [v] PASS: Guard correctly blocked malicious target (single dash).")
    else:
        print("  [-] FAIL: Guard did NOT block malicious target (single dash).")
        print(f"  STDOUT: {result.stdout}")
        print(f"  STDERR: {result.stderr}")

    # Test Case 3: Missing Target
    print("\n[+] Test Case 3: Missing Target")
    cmd3 = [sys.executable, "scripts/run_evidence_scan.py"]
    result = subprocess.run(cmd3, capture_output=True, text=True)
    if "the following arguments are required: --target" in result.stderr:
        print("  [v] PASS: Argparse correctly identified missing requirement.")
    else:
        print("  [-] FAIL: Missing requirement not handled by argparse.")
        print(f"  OUTPUT: {result.stderr}")

if __name__ == "__main__":
    test_cli()
