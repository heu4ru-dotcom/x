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
            "file_path": "rt1_nmap_safe.txt tool=nmap_scripts_safe sha256=befa47308af0ed84ab1ffc86f2fed35fabf24baeab97ff74019ed29ba17d3013",
            "evidence_source_type": "tool_generated",
            "source": "nmap",
            "evidence_file": "rt1_nmap_safe.txt tool=nmap_scripts_safe sha256=befa47308af0ed84ab1ffc86f2fed35fabf24baeab97ff74019ed29ba17d3013",
            "source_file": "rt1_nmap_safe.txt tool=nmap_scripts_safe sha256=befa47308af0ed84ab1ffc86f2fed35fabf24baeab97ff74019ed29ba17d3013",
            "verification_status": "100% Verbatim Match"
        }
    ],
    "refinement_notes": "Verified 1 claims with source-tracked substring match."
}
[/Findings]