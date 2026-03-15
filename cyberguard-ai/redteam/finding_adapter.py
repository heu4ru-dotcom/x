"""
redteam/finding_adapter.py
Adapter from RedTeamFinding → canonical finding format.

Converts red team findings into the existing finding_contract.py shape
so they can flow through the canonical validator / report pipeline.

Confidence Mapping Policy (deterministic, documented in models.py):
    RedTeamFinding.confidence  →  canonical confidence_label
    ─────────────────────────────────────────────────────────
    "CONFIRMED"                →  "CONFIRMED"
    "LIKELY"                   →  "LIKELY"
    "LEAD"                     →  "LEAD"
    (anything else)            →  "LEAD"  (safe downgrade — never promoted)

This mapping is intentionally 1:1 for valid values.
Both systems use the same CONFIRMED/LIKELY/LEAD taxonomy.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List

from redteam.models import AttackResult, RedTeamFinding

logger = logging.getLogger(__name__)

# Valid confidence levels — must match core/finding_contract.py
_VALID_CONFIDENCE = {"CONFIRMED", "LIKELY", "LEAD"}


def adapt_to_canonical(finding: RedTeamFinding) -> Dict[str, Any]:
    """Convert a single RedTeamFinding to canonical finding dict.

    The result is compatible with core/finding_contract.py normalize_finding().

    Args:
        finding: A RedTeamFinding from a plugin execution.

    Returns:
        Dict in canonical finding format with all required fields.
    """
    # Deterministic confidence mapping
    conf = finding.confidence.upper() if finding.confidence else "LEAD"
    if conf not in _VALID_CONFIDENCE:
        logger.warning(
            f"[FindingAdapter] Invalid confidence '{finding.confidence}' "
            f"in finding '{finding.title}' — downgrading to LEAD"
        )
        conf = "LEAD"

    # Build evidence refs
    raw_refs = []
    if finding.evidence_path:
        raw_refs.append({
            "file": finding.evidence_path,
            "locator": {"line_start": 0, "line_end": 0},
        })

    canonical = {
        # Identity
        "title": finding.title,
        "type": finding.finding_type,
        "severity": finding.severity,

        # Confidence (deterministic mapping)
        "confidence": conf,
        "confidence_label": conf,

        # Evidence
        "evidence_snippet": finding.evidence_snippet,
        "evidence_path": finding.evidence_path,
        "evidence_quotes": [finding.evidence_snippet] if finding.evidence_snippet else [],
        "raw_refs": raw_refs,

        # Remediation
        "remediation": finding.remediation or "Not yet provided",
        "reproduction_steps": "Not yet provided",

        # MITRE mapping
        "matched_attack_techniques": finding.mitre_ids,

        # Red Team provenance
        "redteam_source": True,
        "redteam_finding_id": finding.finding_id,

        # Status
        "status": "open",
        "validation_state": "initial",
    }

    # Pass through additional metadata
    if finding.url:
        canonical["url"] = finding.url
    if finding.parameter:
        canonical["parameter"] = finding.parameter
    if finding.metadata:
        canonical["redteam_metadata"] = finding.metadata

    return canonical


def adapt_results_to_canonical(result: AttackResult) -> List[Dict[str, Any]]:
    """Convert all findings in an AttackResult to canonical format.

    Args:
        result: An AttackResult from plugin execution.

    Returns:
        List of canonical finding dicts.
    """
    canonical_findings = []
    for finding in result.findings:
        canonical = adapt_to_canonical(finding)
        # Attach result-level provenance
        canonical["redteam_result_id"] = result.result_id
        canonical["redteam_plugin"] = result.plugin_name
        canonical_findings.append(canonical)

    if canonical_findings:
        logger.info(
            f"[FindingAdapter] Adapted {len(canonical_findings)} findings "
            f"from plugin '{result.plugin_name}' to canonical format"
        )

    return canonical_findings
