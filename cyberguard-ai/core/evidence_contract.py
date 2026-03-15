"""
Evidence Contract for CyberGuard-AI.
Centralizes normalization of evidence records across the pipeline.
"""

import logging
from datetime import datetime
from typing import Any, Dict

logger = logging.getLogger(__name__)

def normalize_evidence(ev: Dict[str, Any]) -> Dict[str, Any]:
    """
    Standardize an evidence record into the canonical contract.
    
    Canonical Fields:
      - task_id:      Unique identifier for the task/command execution
      - tool:         Name of the tool that produced the evidence
      - phase:        Scan phase (e.g., RT0, RT1)
      - stdout:       Raw standard output
      - stderr:       Raw standard error
      - exit_code:    Process exit code (int)
      - success:      Boolean indicating if the command 'worked'
      - ts:           Timestamp (ISO string)
      - filename:     The primary artifact filename in raw_outputs/
      - execution_id: Correlation ID for the specific execution instance
    """
    if not isinstance(ev, dict):
        logger.warning(f"[EVIDENCE_CONTRACT_NORMALIZATION_APPLIED] Input is not a dict: {type(ev)}. Returning empty contract.")
        ev = {}

    original = ev.copy()
    normalized = {}

    # 1. Map Aliases
    # timestamp -> ts
    ts = ev.get("ts") or ev.get("timestamp") or datetime.now().isoformat()
    # file -> filename
    filename = ev.get("filename") or ev.get("file") or "unknown_artifact.txt"
    
    # 2. Assign Fields with Safe Defaults
    normalized["task_id"]      = ev.get("task_id") or "task_unknown"
    normalized["tool"]         = ev.get("tool") or "unknown_tool"
    normalized["phase"]        = ev.get("phase") or "RTX"
    normalized["stdout"]       = ev.get("stdout") or ""
    normalized["stderr"]       = ev.get("stderr") or ""
    normalized["exit_code"]    = ev.get("exit_code") if ev.get("exit_code") is not None else 0
    normalized["success"]     = bool(ev.get("success", False))
    normalized["ts"]           = ts
    normalized["filename"]     = filename
    normalized["execution_id"] = ev.get("execution_id") or ev.get("task_id") or "exec_unknown"

    # 3. Log Normalization if changes were significant
    applied_changes = []
    for key in normalized:
        if key not in original:
            applied_changes.append(key)
        elif original[key] != normalized[key]:
             # Only log if it's not a trivial type conversion
             if str(original[key]) != str(normalized[key]):
                applied_changes.append(f"{key}(updated)")

    if applied_changes:
        logger.warning(
            f"[EVIDENCE_CONTRACT_NORMALIZATION_APPLIED] "
            f"Fields assigned/fallback: {', '.join(applied_changes)} "
            f"(Tool: {normalized['tool']}, Task: {normalized['task_id']})"
        )

    return normalized
