I have completed the source-aware evidence-gating check. results: 1 findings passed 100% verbatim verification.

[Findings]
{
    "claims": [
        {
            "title": "Open Port: 80",
            "severity": "Medium",
            "confidence_label": "CONFIRMED",
            "evidence_snippet": "80/tcp  open     http",
            "tool": "nmap",
            "status": "confirmed",
            "file_path": "rt1_nmap_safe.txt tool=nmap_scripts_safe sha256=c25876a0154c825c71e31a63eb0d802a4adae617394c924bbd23f83ed52792b6",
            "evidence_source_type": "tool_generated",
            "source": "nmap",
            "evidence_file": "rt1_nmap_safe.txt tool=nmap_scripts_safe sha256=c25876a0154c825c71e31a63eb0d802a4adae617394c924bbd23f83ed52792b6",
            "source_file": "rt1_nmap_safe.txt tool=nmap_scripts_safe sha256=c25876a0154c825c71e31a63eb0d802a4adae617394c924bbd23f83ed52792b6",
            "verification_status": "100% Verbatim Match"
        }
    ],
    "refinement_notes": "Verified 1 claims with source-tracked substring match."
}
[/Findings]