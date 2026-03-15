
import os
import sys
import json
from datetime import datetime, timezone

# Add project root to path
sys.path.append(os.path.abspath(os.path.dirname(__file__)))

from core.report_generator import generate_report, save_report_md

def test_professional_report():
    print("Testing Professional Reporting System...")
    
    target = "test-target.com"
    pack_path = "tmp_test_report"
    os.makedirs(pack_path, exist_ok=True)
    
    # Mock Raw Scan Output
    scan_output = """
    Nmap scan report for test-target.com (192.168.1.1)
    Host is up (0.002s latency).
    PORT     STATE SERVICE
    80/tcp   open  http
    443/tcp  open  https
    8080/tcp open  http-proxy
    
    [+] Vulnerability found: SQL Injection on /login.php
    [+] Evidence: error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '''' at line 1
    """
    
    # Mock Structured Findings (Step 8/9 format)
    structured_findings = [
        {
            "finding_id": "VULN-001",
            "title": "SQL Injection on Login Page",
            "severity": "CRITICAL",
            "confidence_label": "CONFIRMED",
            "impact": "Full database compromise and data exfiltration.",
            "likelihood": "HIGH",
            "evidence_quotes": [
                "error in your SQL syntax; check the manual that corresponds to your MySQL server version"
            ],
            "raw_refs": [
                {"file": "login.php", "line_start": 42, "line_end": 45}
            ],
            "remediation": [
                "Use prepared statements (Parameterization).",
                "Implement robust input validation."
            ],
            "cve_refs": ["CVE-2024-XXXX"]
        },
        {
            "finding_id": "VULN-002",
            "title": "Missing Security Headers",
            "severity": "MEDIUM",
            "confidence_label": "CONFIRMED",
            "impact": "Increased risk of XSS and Clickjacking.",
            "evidence_quotes": [
                "X-Frame-Options header missing"
            ],
            "raw_refs": [
                {"file": "headers_analysis.txt", "line_start": 1, "line_end": 10}
            ],
            "remediation": "Add X-Frame-Options and Content-Security-Policy headers."
        }
    ]
    
    print("Generating Mock Report Data (Skipping LLM)...")
    report_data = {
        "target": target,
        "ip_address": "192.168.1.1",
        "os_guess": "Linux",
        "web_server": "Apache",
        "ports": [
            {"port": "80", "protocol": "tcp", "service": "http"},
            {"port": "443", "protocol": "tcp", "service": "https"}
        ],
        "vulnerabilities": structured_findings,
        "risk_score": 8,
        "risk_level": "High",
        "executive_summary": "Overall risk is High due to detected SQL injection vulnerabilities."
    }
    
    print("Saving Markdown Report...")
    report_file = save_report_md(report_data, target, pack_path, termination_reason="Manual Test Completion")
    
    print(f"Report Generated: {report_file}")
    
    if os.path.exists(report_file):
        with open(report_file, 'r', encoding='utf-8') as f:
            content = f.read()
            # Basic validation
            if "# Security Assessment Report" in content and "SQL Injection" in content:
                print("SUCCESS: Professional Report generated with correct content.")
            else:
                print("FAILURE: Report content missing expected elements.")
    else:
        print("FAILURE: Report file not found.")

if __name__ == "__main__":
    test_professional_report()
