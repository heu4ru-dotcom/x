import os
import sys
import logging

# Add root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../')))

from core.report_generator import generate_report, save_report_md

def test_report_generation():
    logging.basicConfig(level=logging.INFO)
    
    mock_target = "testphp.vulnweb.com"
    mock_scan_output = """
Starting Nmap 7.92 ( https://nmap.org ) at 2026-02-18 07:45
Nmap scan report for testphp.vulnweb.com (44.228.249.3)
Host is up (0.051s latency).
rDNS record for 44.228.249.3: ec2-44-228-249-3.us-west-2.compute.amazonaws.com
Not shown: 998 closed tcp ports (reset)
PORT   STATE SERVICE
80/tcp open  http
| http-methods: 
|_  Supported Methods: GET HEAD POST OPTIONS
|_http-title: Home of Acunetix Art
3306/tcp open  mysql
| mysql-info: 
|_  Protocol: 10
|_  Version: 5.5.62-0ubuntu0.14.04.1
|_  Capabilities: 65535

Nmap done: 1 IP address (1 host up) scanned in 2.15 seconds
    """
    
    mock_findings = [
        {
            "title": "Unprotected MySQL Port",
            "severity": "High",
            "status": "confirmed",
            "confidence": 1.0,
            "evidence_snippet": "3306/tcp open mysql",
            "tool": "nmap",
            "source_file": "raw_outputs/nmap_it0.txt"
        },
        {
            "title": "Possible Outdated Apache Version",
            "severity": "Medium",
            "status": "suspected",
            "confidence": 0.6,
            "evidence_snippet": "80/tcp open http",
            "tool": "nmap",
            "source_file": "raw_outputs/nmap_it0.txt"
        }
    ]
    
    pack_path = "tmp_report_test"
    
    print("--- Starting Report Generation Test ---")
    
    # Test 1: With structured findings
    print("\n[Scenario 1] Testing with structured findings...")
    report1 = generate_report(mock_scan_output, mock_target, structured_findings=mock_findings)
    save_report_md(report1, mock_target, os.path.join(pack_path, "scenario1"))
    print(f"Report 1 saved to {pack_path}/scenario1/report_final.md")
    
    # Test 2: Without structured findings (Should trigger Gemini or Fallback)
    print("\n[Scenario 2] Testing without structured findings...")
    report2 = generate_report(mock_scan_output, mock_target)
    save_report_md(report2, mock_target, os.path.join(pack_path, "scenario2"))
    print(f"Report 2 saved to {pack_path}/scenario2/report_final.md")
    
    print("\n--- Test Completed ---")

if __name__ == "__main__":
    test_report_generation()
