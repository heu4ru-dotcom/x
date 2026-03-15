"""
Analytics API for CyberGuard-AI.
Provides /api/analytics/summary — aggregates data from all evidence packs
using ReportBuilder contracts (SSoT). Includes 30-second TTL cache.
"""

import json
import logging
import os
import time
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List

from fastapi import APIRouter

logger = logging.getLogger(__name__)

analytics_bp = APIRouter(prefix="/analytics", tags=["analytics"])

# ---------------------------------------------------------------------------
# In-memory cache with TTL
# ---------------------------------------------------------------------------

_cache_lock = threading.Lock()
_cache: Dict[str, Any] = {"data": None, "ts": 0.0}
_CACHE_TTL = 30  # seconds


def _is_cache_valid() -> bool:
    return _cache["data"] is not None and (time.time() - _cache["ts"]) < _CACHE_TTL


# ---------------------------------------------------------------------------
# Pack aggregation
# ---------------------------------------------------------------------------

def _build_analytics_summary() -> Dict[str, Any]:
    """Scan all evidence_packs, build contracts, aggregate stats."""
    from ui.reporting.report_builder import ReportBuilder

    evidence_dir = os.getenv("CG_EVIDENCE_DIR", "./evidence_packs")
    if not os.path.isdir(evidence_dir):
        logger.warning("Evidence directory not found: %s", evidence_dir)
        return _empty_summary()

    per_report: List[Dict[str, Any]] = []
    severity_totals = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    confidence_totals = {"CONFIRMED": 0, "LIKELY": 0, "LEAD": 0}
    total_findings = 0
    skipped = 0

    for entry in sorted(os.listdir(evidence_dir)):
        pack_path = os.path.join(evidence_dir, entry)
        if not os.path.isdir(pack_path):
            continue

        # Quick sanity: must have scan_result.json to be a valid pack
        scan_result_path = os.path.join(pack_path, "scan_result.json")
        if not os.path.isfile(scan_result_path):
            skipped += 1
            continue

        try:
            builder = ReportBuilder(pack_path)
            contract = builder.build()

            if not contract or not contract.findings:
                skipped += 1
                continue

            # Aggregate severity
            pack_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
            confirmed_count = 0

            for f in contract.findings:
                sev_key = f.severity.upper()
                if sev_key in pack_sev:
                    pack_sev[sev_key] += 1
                conf_key = f.confidence_label.upper()
                if conf_key in confidence_totals:
                    confidence_totals[conf_key] += 1
                if conf_key == "CONFIRMED":
                    confirmed_count += 1

            pack_total = len(contract.findings)
            total_findings += pack_total

            for k in severity_totals:
                severity_totals[k] += pack_sev[k]

            pack_accuracy = (confirmed_count / max(pack_total, 1)) * 100

            per_report.append({
                "pack_name":       contract.metadata.pack_name,
                "target":          contract.metadata.target,
                "timestamp":       contract.metadata.timestamp.isoformat(),
                "risk_score":      contract.metadata.risk_score,
                "risk_level":      contract.metadata.risk_level,
                "severity_counts": pack_sev,
                "confirmed_count": confirmed_count,
                "lead_count":      pack_total - confirmed_count,
                "findings_count":  pack_total,
                "accuracy_percent": round(pack_accuracy, 1),
            })
        except Exception as exc:
            logger.warning("Skipping pack %s: %s", entry, exc)
            skipped += 1

    if skipped:
        logger.info("Analytics: skipped %d incomplete/corrupt evidence packs.", skipped)

    global_confirmed = confidence_totals.get("CONFIRMED", 0)
    global_accuracy = (global_confirmed / max(total_findings, 1)) * 100

    return {
        "totals": {
            "reports":           len(per_report),
            "findings_total":    total_findings,
            "severity_counts":   severity_totals,
            "confidence_counts": confidence_totals,
            "accuracy_percent":  round(global_accuracy, 1),
            "skipped_packs":     skipped,
            "last_updated":      datetime.now(timezone.utc).isoformat(),
        },
        "per_report": per_report,
    }


def _empty_summary() -> Dict[str, Any]:
    return {
        "totals": {
            "reports": 0,
            "findings_total": 0,
            "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "confidence_counts": {"CONFIRMED": 0, "LIKELY": 0, "LEAD": 0},
            "accuracy_percent": 0.0,
            "skipped_packs": 0,
            "last_updated": datetime.now(timezone.utc).isoformat(),
        },
        "per_report": [],
    }


# ---------------------------------------------------------------------------
# Endpoint
# ---------------------------------------------------------------------------

@analytics_bp.get("/summary")
async def get_analytics_summary():
    """
    Aggregated analytics from all evidence packs.
    Uses 30-second in-memory cache to avoid repeated I/O.
    """
    with _cache_lock:
        if _is_cache_valid():
            return _cache["data"]

    # Build outside lock to avoid blocking other requests
    data = _build_analytics_summary()

    with _cache_lock:
        _cache["data"] = data
        _cache["ts"] = time.time()

    return data
