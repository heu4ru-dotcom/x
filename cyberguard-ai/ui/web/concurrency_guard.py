"""
ui/web/concurrency_guard.py
Atomic concurrency enforcement for scan execution.

Ensures that if 'single_scan_mode' is enabled, only one scan with an
active status (starting, running, in_progress) can exist.
Checks memory, disk, and DB states for maximum reliability.
"""

import logging
from threading import Lock
from typing import Optional, Dict, List
from fastapi import HTTPException

from core.app_settings import app_settings
from ui.pipeline_bridge import session_tracker, list_active_summaries, list_recent_summaries

logger = logging.getLogger(__name__)

# Global lock for atomic check-and-create operations
# Guards the window between "checking if active scan exists" and "creating new scan"
scan_start_lock = Lock()

class ConcurrencyGuard:
    """Enforces scan serialization policies."""

    @staticmethod
    def check_and_block():
        """
        Check if a scan is already running and block if single_scan_mode is enabled.
        Raises HTTPException(409) if blocked.
        """
        if not app_settings.get("single_scan_mode"):
            return

        active_sessions = ConcurrencyGuard.get_active_scan_info()
        if active_sessions:
            active = active_sessions[0]
            logger.warning(f"Scan blocked due to single_scan_mode. Active scan: {active['session_id']} target={active['target']}")
            
            raise HTTPException(
                status_code=409,
                detail={
                    "error_code": "SCAN_CONCURRENCY_BLOCKED",
                    "message": "نظام الفحص التسلسلي مفعل: يوجد فحص قيد التنفيذ حالياً. يرجى الانتظار حتى انتهاء الفحص الحالي.",
                    "active_session_id": active["session_id"],
                    "active_target": active["target"],
                    "status": active["status"]
                }
            )

    @staticmethod
    def get_active_scan_info() -> List[Dict]:
        """
        Retrieves info for truly active scans across memory and persistent state.
        Only counts 'starting', 'running', 'in_progress'.
        """
        active_statuses = {"starting", "running", "in_progress"}
        active_found = []

        # 1. Check In-Memory Tracker
        summaries = list_active_summaries()
        for s in summaries:
            status = s.get("status", "").lower()
            if status in active_statuses:
                active_found.append(s)

        # 2. Check Recent Sessions (covers recovery after restart)
        # We check more than 1 recently to ensure we find any recovered active state
        recent = list_recent_summaries(limit=5)
        seen_ids = {s["session_id"] for s in active_found}
        
        for r in recent:
            if r["session_id"] in seen_ids:
                continue
            
            status = r.get("status", "").lower()
            if status in active_statuses:
                active_found.append(r)

        return active_found

# Singleton instance
concurrency_guard = ConcurrencyGuard()
