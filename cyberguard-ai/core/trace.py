"""
Core Trace Module for CyberGuard-AI.
Structured diagnostic/audit trail with thread-safe atomic appends.
"""

import json
import logging
import os
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)

# Global lock to prevent line interleaving in trace.jsonl
_TRACE_LOCK = threading.Lock()

# Required fields for schema validation
REQUIRED_FIELDS: Set[str] = {
    "ts", "stage", "action", "pack_id", "iteration", "status"
}

VALID_STAGES: Set[str] = {
    "planner", "scanner", "critic", "validator", "refiner", "report", "system"
}

VALID_STATUS: Set[str] = {
    "OK", "REJECT", "SKIP", "ERROR"
}

def trace_event(pack_dir: str, record: Dict[str, Any]) -> bool:
    """
    Appends a single JSON trace record to trace.jsonl inside pack_dir.
    Thread-safe and fail-closed per line.
    """
    if not pack_dir:
        return False
        
    # 1. Validation Logic (Fail-Closed per line)
    missing = REQUIRED_FIELDS - set(record.keys())
    if missing:
        logger.warning(f"[TRACE] Record missing fields: {missing}. Skipping.")
        return False
        
    if record["stage"] not in VALID_STAGES:
        logger.warning(f"[TRACE] Invalid stage recorded: {record['stage']}. Skipping.")
        return False

    # 2. Disk Persistence (Locking + Flush)
    trace_path = os.path.join(pack_dir, "trace.jsonl")
    
    try:
        line = json.dumps(record, sort_keys=True) + "\n"
        with _TRACE_LOCK:
            # We open/close for every event to handle external process interruption gracefully
            # but relying on Lock for thread safety.
            with open(trace_path, "a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
                # fsync(f.fileno()) omitted for performance unless requested
        return True
    except Exception as e:
        logger.error(f"[TRACE] Failed to write trace to {trace_path}: {e}")
        return False

# --- Helper Constructors ---

def create_record(
    stage: str,
    action: str,
    pack_id: str,
    iteration: Optional[int] = 0,
    status: str = "OK",
    reason: Optional[str] = None,
    refs: Optional[Dict[str, Any]] = None,
    meta: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    Standard constructor for trace records.
    """
    # Enforce general codes for reasons
    record = {
        "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "stage": stage,
        "action": action,
        "pack_id": pack_id,
        "iteration": iteration,
        "status": status,
        "reason": reason or "",
        "refs": refs or {},
        "meta": meta or {}
    }
    return record

def trace_ok(pack_dir: str, stage: str, action: str, iteration: int = 0, reason: str = "", refs: Dict = None):
    pack_id = os.path.basename(pack_dir)
    rec = create_record(stage, action, pack_id, iteration, "OK", reason, refs)
    return trace_event(pack_dir, rec)

def trace_reject(pack_dir: str, stage: str, action: str, iteration: int = 0, reason: str = "", refs: Dict = None):
    pack_id = os.path.basename(pack_dir)
    rec = create_record(stage, action, pack_id, iteration, "REJECT", reason, refs)
    return trace_event(pack_dir, rec)

def trace_error(pack_dir: str, stage: str, action: str, iteration: int = 0, reason: str = "", refs: Dict = None):
    pack_id = os.path.basename(pack_dir)
    rec = create_record(stage, action, pack_id, iteration, "ERROR", reason, refs)
    return trace_event(pack_dir, rec)
