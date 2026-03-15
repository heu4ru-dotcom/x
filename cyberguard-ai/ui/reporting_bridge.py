"""
reporting_bridge.py — Bridge between CyberGuard-AI scanner and Security Reports System.

STATUS: LOCAL-ONLY MODE
  The external Django reporting system (port 8000) is disabled.
  All report generation and viewing is handled locally via user_routes.py.
  Functions in this module return local data or no-op results.
"""

import os
import json
import glob
import logging
from typing import Optional, Dict, Any

logger = logging.getLogger(__name__)

# ─── Configuration ───

REPORTING_API_URL = os.getenv("CG_REPORTING_API_URL", "http://127.0.0.1:8000/api")
REPORTING_USERNAME = os.getenv("CG_REPORTING_USERNAME", "admin")
REPORTING_PASSWORD = os.getenv("CG_REPORTING_PASSWORD", "admin123")


def get_api_token() -> Optional[str]:
    """
    LOCAL-ONLY: Returns a placeholder token.
    External Django reporting system is disabled.
    """
    return "local_dev_token"


def collect_raw_output(pack_path: str) -> str:
    """
    Read all raw tool outputs from the evidence pack and concatenate them
    into a single text block suitable for local analysis.
    """
    raw_dir = os.path.join(pack_path, "raw_outputs")
    if not os.path.isdir(raw_dir):
        logger.warning(f"No raw_outputs directory found in {pack_path}")
        return ""

    output_parts = []
    for txt_file in sorted(glob.glob(os.path.join(raw_dir, "*.txt"))):
        filename = os.path.basename(txt_file)
        try:
            with open(txt_file, 'r', encoding='utf-8', errors='replace') as f:
                content = f.read()
            if content.strip():
                output_parts.append(f"=== {filename} ===\n{content}")
        except Exception as e:
            logger.debug(f"Skipping {filename}: {e}")

    # Also include the final narrative report if it exists
    report_final = os.path.join(pack_path, "report_final.md")
    if os.path.exists(report_final):
        try:
            with open(report_final, 'r', encoding='utf-8') as f:
                output_parts.append(f"=== Previous AI Analysis ===\n{f.read()}")
        except:
            pass

    return "\n\n".join(output_parts)


def submit_scan_report(pack_path: str, target: str, title: str = "") -> Dict[str, Any]:
    """
    LOCAL-ONLY: External submission is disabled.
    Use local report generation via /reports/ endpoints.
    """
    return {
        "success": False,
        "mode": "local",
        "error": "External reporting system is disabled. Use local report generation."
    }


def get_stats() -> Dict[str, Any]:
    """
    LOCAL-ONLY: Returns real scan counts from the local evidence_packs directory.
    Includes a mode indicator and warning for UI transparency.
    """
    evidence_dir = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "evidence_packs"
    )

    total_scans = 0
    threats_found = 0

    if os.path.isdir(evidence_dir):
        for pack_name in os.listdir(evidence_dir):
            pack_path = os.path.join(evidence_dir, pack_name)
            if os.path.isdir(pack_path) and pack_name.startswith("evidence_pack_"):
                total_scans += 1
                # Count findings from findings.json if it exists
                findings_path = os.path.join(pack_path, "findings.json")
                if os.path.exists(findings_path):
                    try:
                        with open(findings_path, 'r', encoding='utf-8') as f:
                            data = json.load(f)
                            threats_found += len(data.get("claims", []))
                    except Exception:
                        pass

    return {
        "total_scans": total_scans,
        "threats_found": threats_found,
        "mode": "local",
        "warning": "External reporting system disabled. Stats are from local evidence packs.",
        "success": True
    }


def get_reporting_ui_url() -> str:
    """Return local reports URL instead of Django."""
    return "/reports/"


def get_user_token(username, password) -> Optional[str]:
    """LOCAL-ONLY: Returns placeholder token."""
    return "local_user_token"


def sync_user_to_reporting(username, password, full_name="", role="member") -> bool:
    """LOCAL-ONLY: No-op, silently succeeds."""
    return True
