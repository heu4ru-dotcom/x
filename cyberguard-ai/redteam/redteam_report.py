"""
redteam/redteam_report.py
Red Team Campaign → SecurityReportContractV2 Adapter.

Converts Red Team campaign results into the standard report schema
so they can be rendered as professional PDF reports using the
existing pdf_template.py infrastructure.

Usage:
    from redteam.redteam_report import build_report_contract, generate_pdf

    contract = build_report_contract(campaign)
    generate_pdf(contract, "redteam_report.pdf")
"""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from typing import Dict, List, Optional

from redteam.models import AttackResult, RedTeamFinding, ExecutionOutcome
from redteam.scoring import campaign_score, severity_distribution

logger = logging.getLogger(__name__)


def build_report_contract(
    campaign,
    executive_summary: str = "",
    scan_id: str = "",
) -> Dict:
    """Convert a Red Team Campaign into SecurityReportContractV2-compatible dict.

    Args:
        campaign: Campaign object with results, findings, target, etc.
        executive_summary: Custom executive summary. Auto-generated if empty.
        scan_id: Custom scan ID. Uses campaign name if empty.

    Returns:
        Dict matching SecurityReportContractV2 schema.
    """
    target = getattr(campaign, "target", "unknown")
    findings = getattr(campaign, "findings", [])
    results = getattr(campaign, "results", [])
    campaign_name = getattr(campaign, "name", "redteam-campaign")

    # Auto-generate executive summary
    if not executive_summary:
        executive_summary = _generate_executive_summary(campaign_name, target, findings, results)

    # Convert findings
    report_findings = []
    for i, f in enumerate(findings):
        report_findings.append(_convert_finding(f, i))

    # Build tool chain from results
    tool_chain = []
    for result in results:
        tool_chain.append({
            "tool": f"RedTeam: {result.plugin_name}",
            "phase": "adversarial_validation",
            "status": result.outcome.value,
            "duration_sec": result.duration_sec,
            "exit_code": 0 if result.outcome == ExecutionOutcome.SUCCESS else 1,
        })

    # Coverage metrics
    total_findings = len(findings)
    severity_dist = severity_distribution(findings) if findings else {}
    coverage = {
        "total_requests": sum(1 for _ in results),
        "total_errors": sum(1 for r in results if r.outcome in (ExecutionOutcome.ERROR, ExecutionOutcome.TOOL_FAILURE)),
        "urls_discovered": total_findings,
        "parameters_tested": sum(1 for f in findings if f.parameter),
        "sqlmap_status": "N/A",
    }

    # Risk level
    risk_level, risk_score = _calculate_risk(findings)

    # Integrity hash
    content_str = f"{campaign_name}:{target}:{total_findings}:{risk_score}"
    integrity_hash = hashlib.sha256(content_str.encode()).hexdigest()

    return {
        "contract_version": "cg.contract.scan.v2",
        "metadata": {
            "scan_id": scan_id or f"rt-{campaign_name}",
            "target": target,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "pack_name": "redteam_campaign",
            "status": "completed",
            "risk_score": risk_score,
            "risk_level": risk_level,
            "executive_summary": executive_summary,
        },
        "findings": report_findings,
        "coverage": coverage,
        "tool_chain": tool_chain,
        "integrity_hash": integrity_hash,
    }


def generate_pdf(contract_dict: Dict, output_path: str) -> str:
    """Generate a professional PDF report from a contract dict.

    Args:
        contract_dict: Dict matching SecurityReportContractV2 schema.
        output_path: Path to write the PDF file.

    Returns:
        The output_path on success.

    Raises:
        ImportError if pdf dependencies are not available.
    """
    from ui.reporting.schema import SecurityReportContractV2
    from ui.reporting.pdf_template import ProfessionalReportPDF

    # Parse timestamp
    meta = contract_dict["metadata"]
    if isinstance(meta["timestamp"], str):
        meta["timestamp"] = datetime.fromisoformat(meta["timestamp"].replace("Z", "+00:00"))

    contract = SecurityReportContractV2(**contract_dict)
    pdf = ProfessionalReportPDF(contract)
    pdf.create_report(output_path)
    logger.info(f"[RedTeamReport] PDF generated: {output_path}")
    return output_path


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _convert_finding(finding: RedTeamFinding, index: int) -> Dict:
    """Convert a RedTeamFinding to the report Finding schema."""
    return {
        "id": f"RT-{index+1:04d}",
        "title": finding.title,
        "severity": finding.severity.title(),
        "confidence_label": finding.confidence,
        "evidence_snippet": finding.evidence_snippet[:500],
        "tool": f"redteam/{finding.finding_type}",
        "source_file": finding.evidence_path or f"redteam_evidence/{finding.finding_type.lower()}.txt",
        "raw_refs": [{"file": finding.evidence_path, "locator": {"line_start": 0, "line_end": 0}}] if finding.evidence_path else [],
        "recommendation": finding.remediation,
        "impact": _severity_impact(finding.severity),
        "likelihood": finding.confidence,
        "cve_refs": [],
    }


def _generate_executive_summary(
    campaign_name: str, target: str,
    findings: List[RedTeamFinding], results: List[AttackResult]
) -> str:
    """Auto-generate executive summary from campaign results."""
    total = len(findings)
    if total == 0:
        return (
            f"Red Team adversarial validation campaign '{campaign_name}' was executed "
            f"against {target} using {len(results)} security plugins. "
            f"No significant vulnerabilities were identified during this assessment. "
            f"The target demonstrates adequate security posture for the tested attack vectors."
        )

    sev = severity_distribution(findings)
    critical = sev.get("Critical", 0)
    high = sev.get("High", 0)
    medium = sev.get("Medium", 0)

    risk_summary = []
    if critical:
        risk_summary.append(f"{critical} critical")
    if high:
        risk_summary.append(f"{high} high")
    if medium:
        risk_summary.append(f"{medium} medium")

    severity_text = ", ".join(risk_summary) if risk_summary else f"{total} total"

    # Get unique finding types
    types = sorted(set(f.finding_type for f in findings))
    types_text = ", ".join(types[:5])

    return (
        f"Red Team adversarial validation campaign '{campaign_name}' identified "
        f"{total} security findings ({severity_text}) across {len(results)} "
        f"attack plugins targeting {target}. "
        f"Vulnerability categories include: {types_text}. "
        f"{'Immediate remediation is required for critical findings. ' if critical else ''}"
        f"Detailed findings with evidence and remediation guidance follow."
    )


def _calculate_risk(findings: List[RedTeamFinding]):
    """Calculate risk level and score from findings."""
    if not findings:
        return "Info", 0.0

    sev = severity_distribution(findings)
    critical = sev.get("Critical", 0)
    high = sev.get("High", 0)
    medium = sev.get("Medium", 0)
    low = sev.get("Low", 0)

    score = critical * 10 + high * 7 + medium * 4 + low * 1
    # Normalize to 0-100
    max_possible = len(findings) * 10
    normalized = min(100.0, (score / max_possible) * 100) if max_possible else 0.0

    if critical > 0:
        return "Critical", normalized
    if high > 0:
        return "High", normalized
    if medium > 0:
        return "Medium", normalized
    return "Low", normalized


def _severity_impact(severity: str) -> str:
    """Map severity to impact description."""
    impact_map = {
        "Critical": "Direct risk to core assets and data. Immediate exploitation possible.",
        "High": "Significant security risk requiring prompt remediation.",
        "Medium": "Conditional risk that should be addressed in the next development cycle.",
        "Low": "Minor security issue or best-practice deviation.",
        "Info": "Informational finding for security awareness.",
    }
    return impact_map.get(severity.title(), "Impact assessment pending.")
