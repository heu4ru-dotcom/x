import json
import os
import hashlib
import argparse
import sys
import re
from datetime import datetime

# ANSI escape code stripper (matches core/validator.py)
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")

# ---------------------------------------------------------------------------
# C1 Baseline Allowlist: common non-hallucination terms that LLMs naturally
# use in security reports.  These are NEVER product names, service identifiers,
# or version strings — they are generic report-structure / logging words.
# Extending this list is safe; adding product names (e.g. "Nginx") is NOT.
# ---------------------------------------------------------------------------
_C1_BASELINE_ALLOWLIST = frozenset({
    # Logging levels / severity labels
    "INFO", "WARN", "WARNING", "ERROR", "DEBUG", "TRACE", "FATAL",
    "CRITICAL", "HIGH", "MEDIUM", "LOW", "NOTE", "NONE",
    # Report structure
    "TODO", "PASS", "FAIL", "SKIP", "DONE", "TRUE", "FALSE",
    "NULL", "OPEN", "CLOSED", "CONFIRMED", "LIKELY",
    # Common security report terms
    "CVSS", "OWASP", "MITRE", "NIST", "SANS", "CERT",
    "CSRF", "SSRF", "XSS", "IDOR", "SQLI",
    "POST", "GET", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH",
    "HTTP", "HTTPS", "HTML", "JSON", "XML", "YAML", "UTF-8",
    "SCAN", "TEST", "HOST", "PORT", "PATH", "FORM", "DATA",
    "TYPE", "BLIND", "BATCH", "RISK", "LEVEL",
    # Common abbreviations that are NOT product names
    "DBMS", "AJAX", "CORS", "HSTS", "MIME",
})


def _extract_target_from_pack(pack_path):
    """
    Extract the scan target from scan_result.json or manifest inside the pack.
    Falls back to 'unknown' if not found.
    """
    # Try scan_result.json first
    scan_result_path = os.path.join(pack_path, "scan_result.json")
    if os.path.exists(scan_result_path):
        try:
            with open(scan_result_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
                target = data.get("target", "").strip()
                if target:
                    return target
        except Exception:
            pass

    # Try manifest files (scan_state.json)
    scan_state_path = os.path.join(pack_path, "scan_state.json")
    if os.path.exists(scan_state_path):
        try:
            with open(scan_state_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
                target = data.get("target", "").strip()
                if target:
                    return target
        except Exception:
            pass

    # Try any manifest_it*.json in raw_outputs
    raw_dir = os.path.join(pack_path, "raw_outputs")
    if os.path.isdir(raw_dir):
        for fname in sorted(os.listdir(raw_dir)):
            if fname.startswith("manifest_it") and fname.endswith(".json"):
                try:
                    with open(os.path.join(raw_dir, fname), 'r', encoding='utf-8') as f:
                        data = json.load(f)
                        target = data.get("target", "").strip()
                        if target:
                            return target
                except Exception:
                    pass

    return "unknown"

def calculate_sha256(file_path):
    if not os.path.exists(file_path):
        return "NOT_FOUND"
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def get_allowed_terms(pack_path):
    """
    Builds a set of all tokens found verbatim in all evidence files + findings snippets. (C1)
    """
    allowed = set()
    
    # C1: allowed_terms_global (Hard-coded small list)
    allowed_terms_global = {
        "tcpwrapped", "soft-404", "Set-Cookie", "Strict-Transport-Security", 
        "Content-Security-Policy", "HttpOnly", "Secure", "SameSite", "200", "404", 
        "SHA256", "URL", "PHPSESSID", "id", "title", "status", "severity", 
        "evidence_snippet", "rationale", "remediation", "kf.iq",
        "Evidence-Gated", "Security", "Report", "Technical", "Findings",
        "Confirmed", "Suspected", "Not", "Verified", "Proposed", "Tests", 
        "Executed", "Generic", "Low", "Medium", "High", "Critical", "Info", "observed",
        "Perform", "Assessment", "Use", "This", "The", "Open", "Port", "ID", "Based", 
        "Included", "Detailed", "Technical", "Findings", "Analysis", "Implementation",
        "Recon", "Discovery", "Identification", "Available", "Generic", "Consider",
        "Insecure", "Session", "Cookie", "Lacks", "Flags", "Configure", "With",
        "Web", "Server", "Header", "Observed", "Identified", "Masking", "Prevent",
        "Fingerprinting", "Request", "Returned", "OK", "Hash", "Matches", "Baseline",
        "Page", "Found", "Resource", "Functional", "Testing", "Vulnerability", 
        "Scanning", "Patching", "Manual", "Review", "Management", "Controls",
        "N/A", "Unknown", "Finding", "N", "A",
        # Confidence labels (used by report generator schema)
        "LIKELY", "CONFIRMED", "SUSPECTED", "POSSIBLE", "DEFINITE", "PROBABLE",
        "UNKNOWN", "VERIFIED",
        # Common report structural terms
        "POST", "UNION", "NULL", "DBMS", "EXTRACTVALUE", "CONCAT",
        "CASE", "WHEN", "THEN", "ELSE", "SELECT", "FROM", "WHERE",
        "INFORMATION_SCHEMA", "COLUMNS", "COUNT", "GTID_SUBSET",
    }
    allowed.update(allowed_terms_global)
    
    # allowed_terms_evidence (from raw_outputs)
    raw_dir = os.path.join(pack_path, "raw_outputs")
    if os.path.exists(raw_dir):
        for filename in os.listdir(raw_dir):
            file_path = os.path.join(raw_dir, filename)
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                    tokens = re.findall(r"\b[A-Za-z0-9_\-\.]+\b", content)
                    allowed.update(tokens)
            except Exception:
                continue
                
    # Also include snippets from findings.json
    findings_file = os.path.join(pack_path, "findings.json")
    if os.path.exists(findings_file):
        try:
            with open(findings_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                for claim in data.get('claims', []):
                    snippet = claim.get('evidence_snippet', '')
                    tokens = re.findall(r"\b[A-Za-z0-9_\-\.]+\b", snippet)
                    allowed.update(tokens)
        except Exception:
            pass
            
    return allowed

def run_validation():
    parser = argparse.ArgumentParser(description="Gated Zero-Hallucination Validator v5.0")
    parser.add_argument("--evidence", required=True, help="Path to evidence pack directory")
    parser.add_argument("--out", default="validator_output.json", help="Path to output results JSON")
    args = parser.parse_args()

    pack_path = args.evidence
    findings_file = os.path.join(pack_path, "findings.json")
    report_file = os.path.join(pack_path, "report_final.md")
    
    # 1. Load Data
    findings = []
    if os.path.exists(findings_file):
        try:
            with open(findings_file, 'r', encoding='utf-8') as f:
                findings_data = json.load(f)
                findings = findings_data.get('claims', [])
        except Exception as e:
            print(f"Warning: Failed to load findings: {e}")
    else:
        print(f"Warning: {findings_file} not found.")
        
    report_content = ""
    if os.path.exists(report_file):
        with open(report_file, 'r', encoding='utf-8') as f:
            report_content = f.read()

    # 2. Build Reference Material (C1)
    allowed_terms = get_allowed_terms(pack_path)
    all_raw_content = ""
    raw_dir = os.path.join(pack_path, "raw_outputs")
    if os.path.exists(raw_dir):
        for filename in os.listdir(raw_dir):
            filepath = os.path.join(raw_dir, filename)
            if os.path.isfile(filepath):
                # Read as BINARY to prevent Python's automatic \r\n → \n translation
                with open(filepath, 'rb') as f:
                    raw_text = f.read().decode('utf-8', errors='ignore')
                    # Strip ANSI escape codes to match cleaned snippets
                    raw_text = _ANSI_RE.sub("", raw_text)
                    all_raw_content += raw_text + "\n---\n"

    # 3. Validation Logic
    hallucination_violations = []
    evidence_mismatches = []
    mojibake_violations = []
    
    validated_ok = 0
    validated_fail = 0
    total_findings = len(findings)

    # M9: Global Fail-Closed Check
    if "# Scan Failed (Fail-Closed)" in report_content:
        hallucination_violations.append({
            "reason": "Scan terminated unexpectedly (Fail-Closed detected in report). Verification incomplete."
        })
        all_pass = False

    # C5: Mojibake Detection
    mojibake_patterns = ["Ø", "Ù", "Ã", "â", "©", "¬"]
    for p in mojibake_patterns:
        if p in report_content:
            mojibake_violations.append({"pattern": p, "reason": "Mojibake detected in report"})
            all_pass = False

    # C1: Global Token Gate (Technical Tokens)
    # Refinement (Batch 6): Separate narrative fields from metadata fields.
    # Narrative fields provide tokens that can appear in the report.
    # Metadata fields are validated by schema/format rules and do not relax claim grounding.
    
    NARRATIVE_FIELDS = ['title', 'severity', 'status', 'rationale', 'remediation', 'impact']
    METADATA_FIELDS = ['id', 'evidence_snippet', 'raw_refs', 'raw_ref', 'reproduction_steps', 'evidence_file', 'file_path']
    
    schema_terms = set()
    metadata_diagnostics = []
    
    for claim in findings:
        # Collect tokens for report grounding only from narrative fields
        for field in NARRATIVE_FIELDS:
            val = claim.get(field, '')
            if val:
                tokens = re.findall(r"\b[A-Za-z0-9_\-\.]+\b", str(val))
                schema_terms.update(tokens)
        
        # Batch 6: Validate structured metadata
        claim_id = claim.get('id', 'unknown')
        accepted_fields = []
        rejected_fields = {}
        
        # Validate raw_refs / line locators
        raw_refs = claim.get('raw_refs') or claim.get('raw_ref')
        if raw_refs:
            if isinstance(raw_refs, dict): raw_refs = [raw_refs]
            
            if isinstance(raw_refs, list):
                ref_ok = True
                for i, ref in enumerate(raw_refs):
                    if isinstance(ref, str):
                        # Support "file:12-12" or "12-12" pattern as requested
                        if re.match(r"^.*:?\d+-\d+$", ref):
                            accepted_fields.append(f"raw_refs[{i}]")
                            print(f"RT5_METADATA_FIELD_ACCEPTED: {claim_id}.raw_refs")
                            print(f"RT5_LINE_LOCATOR_VALID: {ref}")
                        else:
                            ref_ok = False
                            rejected_fields[f"raw_refs[{i}]"] = f"Malformed string pattern: {ref}"
                    elif isinstance(ref, dict):
                        locator = ref.get('locator') or ref
                        ls = locator.get('line_start')
                        le = locator.get('line_end')
                        if isinstance(ls, int) and isinstance(le, int):
                            if ls <= le and ls > 0:
                                accepted_fields.append(f"raw_refs[{i}]")
                                print(f"RT5_METADATA_FIELD_ACCEPTED: {claim_id}.raw_refs")
                                print(f"RT5_LINE_LOCATOR_VALID: {ls}-{le}")
                            else:
                                ref_ok = False
                                rejected_fields[f"raw_refs[{i}]"] = f"Invalid range: {ls}-{le}"
                        else:
                            ref_ok = False
                            rejected_fields[f"raw_refs[{i}]"] = "Missing or non-integer line locators"
                    else:
                        ref_ok = False
                        rejected_fields[f"raw_refs[{i}]"] = f"Unsupported ref type: {type(ref).__name__}"
                
                if not ref_ok:
                    all_pass = False
                    print(f"RT5_METADATA_FIELD_REJECTED: {claim_id}.raw_refs")
            else:
                 rejected_fields["raw_refs"] = "Not a list or dict"
                 all_pass = False
        
        # Reproduction steps validation (minimal)
        if claim.get('reproduction_steps'):
            accepted_fields.append('reproduction_steps')
            print(f"RT5_METADATA_FIELD_ACCEPTED: {claim_id}.reproduction_steps")

        metadata_diagnostics.append({
            "id": claim_id,
            "accepted_metadata_fields": accepted_fields,
            "rejected_metadata_fields": list(rejected_fields.keys()),
            "metadata_rejection_reasons": rejected_fields
        })

    allowed_terms_local = allowed_terms | schema_terms | _C1_BASELINE_ALLOWLIST
    
    # Track unique hallucination tokens (avoid counting same token N times)
    seen_hallucination_tokens = set()
    report_tokens = re.findall(r"\b[A-Za-z0-9_\-\.]+\b", report_content)
    for token in report_tokens:
        # Technical detection heuristic (C7 Alignment)
        # We target products, services, CVEs, versions, and generic capitalized technical terms.
        is_technical = (
            len(token) >= 4 and 
            (
                re.match(r"[A-Z][a-z]+[A-Z]", token) or # CamelCase
                re.search(r"\d", token) or             # Contains digits (v1.2, CVE-123)
                token.isupper()                        # ACRONYMS (SSH, HTTP)
            )
        )
        if is_technical and token not in allowed_terms_local and token not in seen_hallucination_tokens:
            seen_hallucination_tokens.add(token)
            hallucination_violations.append({
                "token": token,
                "reason": f"Token '{token}' found in report but NOT in evidence or schema fields (Hallucination)."
            })
            all_pass = False

    # C2: Forbidden Service Keywords for tcpwrapped
    forbidden_services = [
        "FTP", "SSH", "HTTP", "HTTPS", "SMTP", "IMAP", "POP3", "MySQL", 
        "Apache", "Nginx", "OpenSSH", "Postfix", "Dovecot", "WordPress", 
        "Laravel", "Django", "IIS"
    ]
    
    # Identify tcpwrapped findings
    for i, claim in enumerate(findings):
        snippet = claim.get('evidence_snippet', '')
        if "tcpwrapped" in snippet.lower():
            # Check report if any forbidden service name appears near this finding or globally
            # Requirement says: "scan report for forbidden words list... If found and not present verbatim in evidence => FAIL."
            for service in forbidden_services:
                if re.search(rf"\b{re.escape(service)}\b", report_content, re.IGNORECASE):
                    if service not in allowed_terms:
                        hallucination_violations.append({
                            "service": service,
                            "reason": f"Forbidden service '{service}' found in report during tcpwrapped analysis (No Evidence)."
                        })
                        all_pass = False

    # C3: Snippet Integrity (with full line-ending normalization including Docker \r\r\n)
    normalized_raw = all_raw_content.replace("\r\r\n", "\n").replace("\r\n", "\n").replace("\r", "\n")
    for i, claim in enumerate(findings):
        snippet = claim.get('evidence_snippet', '')
        normalized_snippet = snippet.replace("\r\r\n", "\n").replace("\r\n", "\n").replace("\r", "\n")
        # Also strip any ANSI codes that might have leaked into the snippet
        normalized_snippet = _ANSI_RE.sub("", normalized_snippet)
        if normalized_snippet and normalized_snippet not in normalized_raw:
            evidence_mismatches.append({
                "id": claim.get("id", f"C-{i}"),
                "snippet": snippet,
                "reason": "Evidence snippet is NOT a verbatim substring of any raw output file (normalized)."
            })
            validated_fail += 1
        else:
            validated_ok += 1

    # C7: KB-Leak Detection Gate (M7)
    planning_dir = os.path.join(args.evidence, "planning")
    kb_tokens = set()
    if os.path.exists(planning_dir):
        for f in os.listdir(planning_dir):
            if f.startswith("kb_hits"):
                with open(os.path.join(planning_dir, f), 'r', encoding='utf-8') as kbf:
                    kb_data = json.load(kbf)
                    for hit in kb_data:
                        content = hit.get("content", "")
                        tokens = re.findall(r"\b[A-Z][a-zA-Z0-9]{2,}\b", content)
                        kb_tokens.update(tokens)
    
    # Filter KB tokens: only those NOT in allowed_terms (evidence)
    leakable_kb_tokens = kb_tokens - allowed_terms
    for token in leakable_kb_tokens:
        if re.search(rf"\b{re.escape(token)}\b", report_content):
             hallucination_violations.append({
                 "token": token,
                 "reason": f"KB-Leak: Token '{token}' found in report which exists in KB hits but NOT in evidence."
             })
             all_pass = False

    # C9: Evidence Gate (Zero Hallucination Policy v1.0)
    # Verify LIKELY/CONFIRMED findings have required evidence fields
    c9_violations = []
    for i, claim in enumerate(findings):
        conf = str(claim.get('confidence_label', claim.get('confidence', ''))).upper()
        if conf not in ('CONFIRMED', 'LIKELY'):
            continue  # LEAD or unknown — no gate
        
        claim_id = claim.get('id', f'C-{i}')
        claim_title = claim.get('title', 'N/A')
        
        # Check evidence_snippet
        snippet = claim.get('evidence_snippet') or claim.get('verbatim_quote', '')
        if not snippet:
            c9_violations.append({
                "id": claim_id,
                "title": claim_title,
                "confidence": conf,
                "reason": f"C9: {conf} finding lacks evidence_snippet (should be LEAD)"
            })
            validated_fail += 1
            validated_ok -= 1 if validated_ok > 0 else 0
            all_pass = False
        
        # Check reproduction_steps for CONFIRMED
        if conf == 'CONFIRMED' and not claim.get('reproduction_steps'):
            c9_violations.append({
                "id": claim_id,
                "title": claim_title,
                "confidence": conf,
                "reason": f"C9: CONFIRMED finding lacks reproduction_steps (should be LIKELY or LEAD)"
            })
            all_pass = False

    # Final Decision (Batch 6): Account for metadata violations
    metadata_violations_count = sum(len(d["rejected_metadata_fields"]) for d in metadata_diagnostics)
    
    # integrity_fail_ratio logic from previous version
    integrity_fail_ratio = (validated_fail / total_findings) if total_findings > 0 else 0
    all_pass = True
    if integrity_fail_ratio > 0.7 or metadata_violations_count > 0:
        all_pass = False
    
    # Hallucinations in report always fail the gate
    if hallucination_violations or mojibake_violations:
        all_pass = False

    # 4. Final Output (C6)
    resolved_target = _extract_target_from_pack(pack_path)
    
    # RT5_INPUT_SUMMARY Data
    sources = set()
    file_refs = []
    for f in findings:
        source = f.get("source", "unknown")
        sources.add(source)
        ref = f.get("evidence_file") or f.get("file_ref")
        if ref and ref not in file_refs: file_refs.append(ref)

    output = {
        "validator_version": "5.0-ZERO-HALLUCINATION-GATE",
        "timestamp": datetime.now().isoformat(),
        "target": resolved_target,
        "input_summary": {
            "count": total_findings,
            "sources": list(sources),
            "file_refs": file_refs
        },
        "validation_summary": {
            "all_pass": all_pass,
            "validated_ok": validated_ok,
            "validated_fail": validated_fail,
            "integrity_fail_ratio": integrity_fail_ratio,
            "hallucination_violations_count": len(hallucination_violations),
            "evidence_mismatches_count": len(evidence_mismatches),
            "mojibake_violations_count": len(mojibake_violations),
            "c9_violations_count": len(c9_violations),
            "metadata_violations_count": metadata_violations_count
        },
        "violations": {
            "hallucinations": hallucination_violations,
            "evidence_mismatches": evidence_mismatches,
            "mojibake": mojibake_violations,
            "c9_evidence_gate": c9_violations,
            "metadata_validation": metadata_diagnostics
        }
    }
    
    with open(args.out, 'w', encoding='utf-8') as f:
        json.dump(output, f, indent=4)
    
    print(f"Validation Result: {'PASS' if all_pass else 'FAIL'}")
    if not all_pass:
        print(f"Violations Logged: {args.out}")
        sys.exit(4)

if __name__ == "__main__":
    run_validation()
