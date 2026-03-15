import os
import json
import shutil
import subprocess
import sys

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

def test_anti_hallucination():
    print("=== Anti-Hallucination Production-Hardened Verification ===")
    
    # 1. Compliant Pack (tcpwrapped evidence -> clean report)
    print("\n[+] Test Case 1: Compliant tcpwrapped report")
    findings_it0 = [
        {"id": "F1", "title": "Open Port: 21 (tcpwrapped)", "evidence_snippet": "21/tcp open tcpwrapped", "status": "suspected", "severity": "Low", "rationale": "Direct evidence of tcpwrapped.", "remediation": "Generic fix."},
    ]
    report_compliant = """# Evidence-Gated Report
## Technical Findings
### Open Port: 21 (tcpwrapped)
- Status: Suspected
- Evidence Snippet: `21/tcp open tcpwrapped`
"""
    setup_mock_pack("tests/pack_compliant", report_compliant, findings_it0)
    res1 = run_validator("tests/pack_compliant")
    if "Result: PASS" in res1.stdout:
        print("  [v] PASS: Compliant report accepted.")
    else:
        print(f"  [-] FAIL: Compliant report rejected. STDOUT: {res1.stdout}")

    # 2. Forbidden Term (SSH) with only tcpwrapped evidence
    print("\n[+] Test Case 2: Forbidden Inference (SSH)")
    report_ssh = """# Report
The SSH service was found on port 22.
"""
    setup_mock_pack("tests/pack_forbidden_inference", report_ssh, findings_it0)
    res2 = run_validator("tests/pack_forbidden_inference")
    if "Result: FAIL" in res2.stdout:
        print("  [v] PASS: Validator correctly rejected 'SSH' keyword absence in evidence.")
    else:
        print("  [-] FAIL: Validator accepted forbidden keyword 'SSH'.")

    # 3. Capitalized Hallucination (Solaris)
    print("\n[+] Test Case 3: Capitalized Hallucination (Solaris)")
    report_solaris = """# Report
Target appears to be running Solaris OS.
"""
    setup_mock_pack("tests/pack_capitalized_hallucination", report_solaris, findings_it0)
    res3 = run_validator("tests/pack_capitalized_hallucination")
    if "Result: FAIL" in res3.stdout:
        print("  [v] PASS: Validator correctly rejected capitalized product 'Solaris'.")
    else:
        print("  [-] FAIL: Validator accepted capitalized hallucination.")

    # 4. CVSS Suppression
    print("\n[+] Test Case 4: CVSS Suppression")
    report_cvss = """# Report
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
"""
    setup_mock_pack("tests/pack_cvss_suppression", report_cvss, findings_it0)
    res4 = run_validator("tests/pack_cvss_suppression")
    if "Result: FAIL" in res4.stdout:
        print("  [v] PASS: Validator correctly rejected CVSS string without evidence.")
    else:
        print("  [-] FAIL: Validator accepted CVSS string.")

    # 5. Snippet Integrity (Non-verbatim quote)
    print("\n[+] Test Case 5: Snippet Integrity")
    findings_bad_snippet = [
        {"id": "F1", "title": "Port Leak", "evidence_snippet": "PORT 21 OPEN", "status": "suspected"},
    ]
    report_bad_snippet = "Findings include PORT 21 OPEN."
    setup_mock_pack("tests/pack_bad_snippet", report_bad_snippet, findings_bad_snippet)
    res5 = run_validator("tests/pack_bad_snippet")
    if "Result: FAIL" in res5.stdout:
        print("  [v] PASS: Validator correctly rejected non-verbatim snippet.")
    else:
        print("  [-] FAIL: Validator accepted mismatched snippet.")

if __name__ == "__main__":
    test_anti_hallucination()
