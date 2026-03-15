"""
redteam/scoring.py
Scoring and analytics for red team campaigns.

Backwards compatible: detection_rate() and coverage() are unchanged.
New additions: mttd(), campaign_score(), severity_distribution().

Scoring is ADVISORY ONLY in Phase 1 — it reports analytics
but does NOT gate or influence orchestration decisions.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Dict, List, Optional

if TYPE_CHECKING:
    from redteam.models import AttackResult, RedTeamFinding


# ---------------------------------------------------------------------------
# Original functions (UNCHANGED — backwards compatible)
# ---------------------------------------------------------------------------

def detection_rate(detections: int, total_actions: int) -> float:
    """Ratio of detected actions to total actions."""
    if total_actions == 0:
        return 0.0
    return detections / total_actions


def coverage(techniques_used: List[str], techniques_possible: List[str]) -> float:
    """Fraction of possible techniques that were exercised."""
    if not techniques_possible:
        return 0.0
    return len(set(techniques_used) & set(techniques_possible)) / len(techniques_possible)


# ---------------------------------------------------------------------------
# New scoring functions (Phase 1B — advisory only)
# ---------------------------------------------------------------------------

def mttd(started_at_iso: str, detected_at_iso: str) -> float:
    """Mean Time To Detect — seconds between start and detection.

    Both arguments are ISO 8601 timestamp strings.
    Returns 0.0 if parsing fails or timestamps are invalid.
    """
    from datetime import datetime
    try:
        t_start = datetime.fromisoformat(started_at_iso)
        t_detect = datetime.fromisoformat(detected_at_iso)
        delta = (t_detect - t_start).total_seconds()
        return max(0.0, delta)
    except (ValueError, TypeError):
        return 0.0


def severity_distribution(findings: List["RedTeamFinding"]) -> Dict[str, int]:
    """Count findings by severity level.

    Returns: {"Critical": N, "High": N, "Medium": N, "Low": N, "Info": N}
    """
    dist = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        sev = f.severity if hasattr(f, "severity") else str(f.get("severity", "Info") if isinstance(f, dict) else "Info")
        # Normalize casing
        for key in dist:
            if sev.lower() == key.lower():
                dist[key] += 1
                break
        else:
            dist["Info"] += 1
    return dist


def campaign_score(
    results: List["AttackResult"],
    technique_universe: Optional[List[str]] = None,
) -> Dict:
    """Composite campaign score (advisory — for reporting only).

    Args:
        results: List of AttackResult from all campaign steps.
        technique_universe: Full MITRE technique list for coverage calc.

    Returns:
        {
            "total_steps": int,
            "outcomes": {"success": N, "partial": N, ...},
            "total_findings": int,
            "severity_distribution": {...},
            "technique_coverage_pct": float,
            "execution_time_total_sec": float,
        }
    """
    from redteam.models import ExecutionOutcome

    # Count outcomes
    outcome_counts = {e.value: 0 for e in ExecutionOutcome}
    all_findings = []
    total_time = 0.0
    all_mitre = set()

    for r in results:
        outcome_counts[r.outcome.value] = outcome_counts.get(r.outcome.value, 0) + 1
        all_findings.extend(r.findings)
        total_time += r.duration_sec
        # Collect MITRE IDs from findings
        for f in r.findings:
            if hasattr(f, "mitre_ids"):
                all_mitre.update(f.mitre_ids)

    # Coverage
    cov_pct = 0.0
    if technique_universe:
        cov_pct = coverage(list(all_mitre), technique_universe) * 100

    return {
        "total_steps": len(results),
        "outcomes": outcome_counts,
        "total_findings": len(all_findings),
        "severity_distribution": severity_distribution(all_findings),
        "technique_coverage_pct": round(cov_pct, 1),
        "execution_time_total_sec": round(total_time, 2),
    }
