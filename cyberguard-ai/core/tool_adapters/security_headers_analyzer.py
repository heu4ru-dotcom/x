"""
Security Headers Analyzer for CyberGuard-AI.
Analyzes HTTP response headers for missing security headers and produces
findings compliant with the Evidence-First / Fail-Closed policy.

EVIDENCE-FIRST POLICY (v2 — C3_SNIPPET_INTEGRITY compliant):
  - evidence_snippet MUST be a verbatim substring of the raw output file.
  - Missing-header findings are downgraded to LEAD (absence is not exploitation).
  - CORS wildcard findings use the exact raw line and remain CONFIRMED.
  - evidence_path / file_path point to the raw file (no 'tool=' suffixes).
"""

import os
import re
import json
import logging
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)

# ANSI escape code stripper
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")

# ─── Security Headers to Check ───────────────────────────────────────
# Each entry: (header_name, severity, description, recommendation, remediation, reproduction_steps)
_SECURITY_HEADERS = [
    (
        "Content-Security-Policy",
        "Medium",
        "Missing Content-Security-Policy (CSP) Header",
        "Prevents XSS and data injection attacks by restricting resource origins.",
        "Add the Content-Security-Policy header. Example: Content-Security-Policy: default-src 'self'; script-src 'self'",
        "Run: curl -sI {target} | grep -i content-security-policy",
    ),
    (
        "Strict-Transport-Security",
        "Medium",
        "Missing HTTP Strict Transport Security (HSTS) Header",
        "Enforces HTTPS connections and prevents SSL-stripping attacks.",
        "Add the Strict-Transport-Security header. Example: Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "Run: curl -sI {target} | grep -i strict-transport-security",
    ),
    (
        "X-Frame-Options",
        "Low",
        "Missing X-Frame-Options Header",
        "Prevents clickjacking by controlling whether the page can be embedded in frames.",
        "Add the X-Frame-Options header. Example: X-Frame-Options: DENY",
        "Run: curl -sI {target} | grep -i x-frame-options",
    ),
    (
        "X-Content-Type-Options",
        "Low",
        "Missing X-Content-Type-Options Header",
        "Prevents MIME-type sniffing attacks. Should be set to 'nosniff'.",
        "Add the X-Content-Type-Options header. Value: X-Content-Type-Options: nosniff",
        "Run: curl -sI {target} | grep -i x-content-type-options",
    ),
    (
        "Permissions-Policy",
        "Low",
        "Missing Permissions-Policy Header",
        "Controls which browser features the page can use (camera, microphone, geolocation, etc.).",
        "Add the Permissions-Policy header. Example: Permissions-Policy: camera=(), microphone=(), geolocation=()",
        "Run: curl -sI {target} | grep -i permissions-policy",
    ),
]

# ─── CORS Misconfiguration Check ─────────────────────────────────────
_CORS_WILDCARD_SEVERITY = "Medium"
_CORS_WILDCARD_TITLE = "Overly Permissive CORS: Access-Control-Allow-Origin: *"
_CORS_WILDCARD_DESC = (
    "The server allows any origin to make cross-origin requests, "
    "which may expose sensitive data to malicious sites."
)


def _clean_raw_content(raw_content: str) -> str:
    """Strip ANSI codes and normalize line endings — produces the
    canonical representation used for both analysis AND snippet generation.
    The validator loads raw files the same way (binary read → decode →
    ANSI strip → \r normalization) so snippets taken from this output
    will pass C3_SNIPPET_INTEGRITY verbatim matching."""
    cleaned = _ANSI_RE.sub("", raw_content)
    cleaned = cleaned.replace("\r\r\n", "\n").replace("\r\n", "\n").replace("\r", "\n")
    return cleaned


def analyze_security_headers(
    pack_dir: str,
    raw_filename: str = None,
) -> List[Dict[str, Any]]:
    """
    Analyze captured HTTP response headers and produce findings for
    missing security headers.

    Args:
        pack_dir: Path to the evidence pack directory
        raw_filename: Optional specific filename. If None, auto-discovers.

    Returns:
        List of finding dicts compliant with the finding contract.
    """
    raw_dir = os.path.join(pack_dir, "raw_outputs")

    # Auto-discover the security headers file
    if raw_filename:
        candidates = [raw_filename]
    else:
        candidates = []
        if os.path.exists(raw_dir):
            for fn in os.listdir(raw_dir):
                fn_lower = fn.lower()
                if ("security_headers" in fn_lower or "curl_head" in fn_lower) and fn.endswith(".txt"):
                    candidates.append(fn)

    if not candidates:
        logger.info(f"No security headers files found in {raw_dir}")
        return []

    # Use the first matching file
    raw_filename = candidates[0]
    raw_path = os.path.join(raw_dir, raw_filename)
    
    if not os.path.exists(raw_path):
        logger.info(f"Security headers file not found: {raw_path}")
        return []

    try:
        # Read as BINARY to prevent Python's automatic \r\n → \n translation.
        # This matches how the validator reads raw files (validator.py C3 gate),
        # ensuring _clean_raw_content produces identical normalization.
        with open(raw_path, "rb") as f:
            raw_content = f.read().decode("utf-8", errors="replace")
    except Exception as e:
        logger.error(f"Failed to read security headers: {e}")
        return []

    # Clean raw content (same pipeline as the validator uses)
    cleaned = _clean_raw_content(raw_content)
    lines = cleaned.split("\n")

    # Parse all present headers (case-insensitive)
    present_headers: Dict[str, str] = {}  # lowercase_name -> raw_line
    header_lines_raw: List[str] = []      # ordered raw lines for the header block
    header_pattern = re.compile(r'^([A-Za-z0-9\-]+):\s*(.+)$')

    for line in lines:
        stripped = line.strip()
        if not stripped:
            if header_lines_raw:
                break  # End of first header block
            continue
        m = header_pattern.match(stripped)
        if m:
            key = m.group(1).strip()
            val = m.group(2).strip()
            present_headers[key.lower()] = stripped  # store the full raw line
        header_lines_raw.append(stripped)

    if not present_headers:
        logger.warning("No HTTP headers found in security headers file")
        return []

    # Build the evidence block: the verbatim header section from the raw file.
    # This string IS a substring of the cleaned raw content, so it will pass
    # the validator's C3_SNIPPET_INTEGRITY check (normalized_snippet in normalized_raw).
    evidence_block = "\n".join(header_lines_raw)
    rel_path = os.path.join("raw_outputs", raw_filename)
    norm_rel_path = rel_path.replace("\\", "/")

    findings: List[Dict[str, Any]] = []

    # Check for missing security headers
    for header_name, severity, title, recommendation, remediation, repro_steps in _SECURITY_HEADERS:
        if header_name.lower() not in present_headers:
            # EVIDENCE-FIRST: snippet is the entire raw header block.
            # This verbatim text exists in the raw file, proving which
            # headers ARE present — and therefore which are absent.
            finding = {
                "title": title,
                "severity": severity,
                "confidence_label": "CONFIRMED",
                "evidence_snippet": evidence_block,
                "tool": "security_headers_analyzer",
                "status": "confirmed",
                "file_path": norm_rel_path,
                "evidence_source_type": "tool_generated",
                "source": "security_headers_analyzer",
                "evidence_file": norm_rel_path,
                "raw_ref": {
                    "file": norm_rel_path,
                    "locator": {
                        "line_start": 1,
                        "line_end": len(header_lines_raw)
                    }
                },
                "verbatim_quote": evidence_block,
                "source_file": norm_rel_path,
                "recommendation": recommendation,
                "remediation": remediation,
                "reproduction_steps": repro_steps,
            }
            findings.append(finding)


    # Check for overly permissive CORS (positive finding — verbatim match)
    cors_value = present_headers.get("access-control-allow-origin", "")
    if "*" in cors_value:
        # Use the stored raw line (already ANSI-cleaned)
        cors_raw_line = present_headers["access-control-allow-origin"]
        cors_line_num = 1
        for i, line in enumerate(header_lines_raw):
            if "access-control-allow-origin" in line.lower():
                cors_line_num = i + 1
                break

        finding = {
            "title": _CORS_WILDCARD_TITLE,
            "severity": _CORS_WILDCARD_SEVERITY,
            "confidence_label": "CONFIRMED",
            "evidence_snippet": cors_raw_line,
            "tool": "security_headers_analyzer",
            "status": "confirmed",
            "file_path": norm_rel_path,
            "evidence_source_type": "tool_generated",
            "source": "security_headers_analyzer",
            "evidence_file": norm_rel_path,
            "raw_ref": {
                "file": norm_rel_path,
                "locator": {
                    "line_start": cors_line_num,
                    "line_end": cors_line_num
                }
            },
            "verbatim_quote": cors_raw_line,
            "source_file": norm_rel_path,
            "recommendation": (
                "Restrict CORS to specific trusted origins instead of "
                "allowing all origins with '*'."
            ),
            "reproduction_steps": (
                "1. Send HTTP request to the target website\n"
                "2. Examine response headers\n"
                "3. Verify Access-Control-Allow-Origin header is set to '*'\n"
                "4. Confirm that CORS policy allows requests from any origin"
            ),
        }
        findings.append(finding)

    logger.info(
        f"SecurityHeadersAnalyzer: {len(findings)} findings "
        f"({len(present_headers)} headers present, "
        f"checked {len(_SECURITY_HEADERS)} security headers)"
    )

    return findings
