"""
Adaptive Scan Gates for CyberGuard-AI.
Decides whether to continue, skip, or stop based on evidence and validator metrics.
"""

from typing import Dict, List, Any, Optional
import logging

logger = logging.getLogger(__name__)

# Constants / Thresholds
REJECT_RATIO_THRESHOLD = 0.7
MIN_VALIDATED_FINDINGS = 3
MIN_TOTAL_FOR_RATIO = 5

def compute_surface_metrics(observations: List[Dict[str, Any]]) -> Dict[str, int]:
    """
    Aggregates metrics from observations to evaluate attack surface.
    """
    metrics = {
        "ports": 0,
        "http_status": 0,
        "http_headers": 0,
        "tls_cert": 0,
        "discovery_markers": 0
    }
    
    for obs in observations:
        # Check both legacy 'type' and newer 'observation_type' keys
        obs_type = obs.get("type") or obs.get("observation_type", "")
        
        if obs_type == "PORT_OPEN":
            metrics["ports"] += 1
        elif obs_type == "HTTP_STATUS":
            metrics["http_status"] += 1
        elif obs_type == "HTTP_HEADER":
            metrics["http_headers"] += 1
        elif obs_type == "TLS_CERT":
            metrics["tls_cert"] += 1
        elif obs_type in [
            "PATH_DISCOVERED", "PARAM_DISCOVERED", "ROBOTS_RULE", 
            "ROBOTS_DISALLOW", "ROBOTS_ALLOW", "SITEMAP_URL", "SITEMAP_ENTRY",
            "HTML_LINK", "JS_SCRIPT_SRC", "FORM_ACTION", "INPUT_NAME"
        ]:
            metrics["discovery_markers"] += 1
            
    return metrics

import json
import os

def gate_decision(
    iteration: int,
    metrics: Dict[str, int],
    validator_stats: Dict[str, int],
    manifest: Optional[Dict[str, Any]] = None,
    pack_path: Optional[str] = None
) -> Dict[str, Any]:
    """
    Evaluates gates and returns a decision.
    
    validator_stats should contain: {"ok": int, "reject": int}
    """
    decision = {"action": "CONTINUE", "reason": None}
    
    ok = validator_stats.get("ok", 0)
    reject = validator_stats.get("reject", 0)
    total = ok + reject

    # GATE C: FAIL-CLOSED STOP ON UNSTABLE SIGNAL
    if total >= MIN_TOTAL_FOR_RATIO:
        ratio = reject / total
        if ratio >= REJECT_RATIO_THRESHOLD and ok < MIN_VALIDATED_FINDINGS:
            decision = {"action": "STOP", "reason": "HIGH_REJECTION_RATIO"}

    # GATE A: After Iteration 1 (Recon)
    if iteration == 1 and decision["action"] == "CONTINUE":
        if (
            metrics["ports"] == 0 
            and metrics["http_status"] == 0 
            and metrics["http_headers"] == 0 
            and metrics["tls_cert"] == 0
        ):
            decision = {"action": "STOP", "reason": "NO_SURFACE_AFTER_RECON"}

    # GATE B: After Iteration 2 (Discovery/Deep Scan)
    if iteration == 2 and decision["action"] == "CONTINUE":
        # Task 3: Check manifest for discovery artifact
        discovery_in_manifest = False
        discovery_count = 0
        
        if manifest:
            for f in manifest.get("files", []):
                if f.get("name") == "rt0_discovered_urls.json":
                    discovery_in_manifest = True
                    break
        
        # Check disk for diagnostic purposes
        disk_artifact_exists = False
        if pack_path:
            disc_path = os.path.join(pack_path, "raw_outputs", "rt0_discovered_urls.json")
            if os.path.exists(disc_path):
                disk_artifact_exists = True
                try:
                    with open(disc_path, "r") as f:
                        data = json.load(f)
                        discovery_count = data.get("count", 0)
                except: pass

        if discovery_in_manifest:
            if discovery_count > 0:
                # We have discovery, so we definitely don't stop for NO_DISCOVERY_ARTIFACTS
                pass
            elif ok == 0 and metrics.get("discovery_markers", 0) == 0:
                decision = {"action": "STOP", "reason": "NO_DISCOVERY_ARTIFACTS"}
        elif disk_artifact_exists:
            # File is on disk but NOT in manifest - Fail Closed Diagnostic
            decision = {"action": "STOP", "reason": "DISCOVERY_PRESENT_BUT_NOT_MANIFESTED"}
        elif ok == 0 and metrics.get("discovery_markers", 0) == 0:
            decision = {"action": "STOP", "reason": "NO_DISCOVERY_ARTIFACTS"}

    # ── Quality Warnings (informational, never fail the scan) ──
    warnings = []

    # DEGRADED_HTTP_METADATA: Got HTTP status but 0 headers parsed
    if metrics.get("http_status", 0) >= 1 and metrics.get("http_headers", 0) == 0:
        warnings.append("DEGRADED_HTTP_METADATA")

    # DEGRADED_DISCOVERY_METADATA: Discovery artifact exists but 0 markers extracted
    discovery_exists = False
    if manifest:
        for f in manifest.get("files", []):
            if f.get("tool") == "discovery" or f.get("name") == "rt0_discovered_urls.json":
                discovery_exists = True
                break
    if discovery_exists and metrics.get("discovery_markers", 0) == 0:
        warnings.append("DEGRADED_DISCOVERY_METADATA")

    decision["warnings"] = warnings

    # Structured Logging
    log_data = {
        "iteration": iteration,
        "action": decision["action"],
        "reason": decision["reason"],
        "warnings": warnings,
        "metrics": metrics,
        "validator": validator_stats
    }
    logger.info(f"GATE_DECISION {json.dumps(log_data)}")

    return decision

