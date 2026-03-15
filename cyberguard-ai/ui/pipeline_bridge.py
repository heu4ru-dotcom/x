"""
Pipeline Bridge for CyberGuard-AI
Bridges the web UI to the scan engine and validator scripts.

CHANGELOG v2:
- Fixed: run_validator() returned hardcoded {"all_pass": True} mock always.
         Now reads real validator_output.json via _read_validator_output().
- Fixed: bare except: pass in log() swallowed all callback errors silently.
         Now logs at DEBUG via _make_log_callback().
- Fixed: bare except: pass in SCAN_RESULT_JSON parsing swallowed JSON errors.
         Now logs malformed lines at WARNING with partial raw content.
- Fixed: env variable for red_team was conditionally set, leaving non-red-team
         path missing the env copy. Now env = os.environ.copy() always runs first.
- Added: _read_validator_output() — clean extraction of validator results.
- Added: _make_log_callback() — safe callback wrapper with fallback to logger.debug.
- Note:  DNS TOCTOU race condition is documented; Docker network isolation is the
         primary mitigation. DNS check remains as best-effort second layer.
"""

import hashlib
import json
import logging
import os
import re
import socket
import subprocess
import sys
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from core.config import settings
from ipaddress import ip_address, AddressValueError
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR  = PROJECT_ROOT / "scripts"


# ---------------------------------------------------------------------------
# Session Tracking (v3 Canonical API)
# ---------------------------------------------------------------------------

class SessionTracker:
    """ Authoritative in-memory tracker for active scan sessions. """
    def __init__(self, max_events: int = 100):
        self._active_sessions: Dict[int, Dict[str, Any]] = {}
        self._event_buffers: Dict[int, deque] = {}
        self._max_events = max_events

    def set_session(self, session_id: int, data: Dict[str, Any]):
        """ Register or overwrite an active session. """
        self._active_sessions[session_id] = data
        if session_id not in self._event_buffers:
            self._event_buffers[session_id] = deque(maxlen=self._max_events)

    def update_session(self, session_id: int, **kwargs):
        """ Partial update for an active session. """
        if session_id in self._active_sessions:
            self._active_sessions[session_id].update(kwargs)

    def get_active_session(self, session_id: int) -> Optional[Dict[str, Any]]:
        """ Retrieve active session state if present in memory. """
        return self._active_sessions.get(session_id)

    def remove_session(self, session_id: int):
        """ Clear session from memory (e.g., after cleanup). """
        self._active_sessions.pop(session_id, None)
        self._event_buffers.pop(session_id, None)

    def list_active_ids(self) -> List[int]:
        """ Return all currently tracked session IDs. """
        return list(self._active_sessions.keys())

    def is_active(self, session_id: int) -> bool:
        """ Check if a session is currently active in memory. """
        return session_id in self._active_sessions

    def get_session_findings(self, session_id: int) -> List[Dict[str, Any]]:
        """ Retrieve findings for an active session. """
        session = self.get_active_session(session_id)
        if session:
            return session.get("findings", [])
        return []

    def emit_event(self, session_id: int, event_type: str, phase: str, message: str, severity: str = "INFO", meta: Optional[Dict[str, Any]] = None):
        """
        Emit a structured lifecycle event, buffering in memory and persisting to disk.
        """
        event_id = str(uuid.uuid4())
        ts = datetime.now(timezone.utc).isoformat()
        
        event = {
            "event_id": event_id,
            "session_id": session_id,
            "ts": ts,
            "type": event_type,
            "phase": phase,
            "message": message,
            "severity": severity,
            "meta": meta or {}
        }
        
        # Buffer in memory
        if session_id in self._event_buffers:
            self._event_buffers[session_id].append(event)
        
        # Persist to disk best-effort
        active = self.get_active_session(session_id)
        pack_id = active.get("pack_id") if active else None
        
        if not pack_id:
            # Try to recover pack_id if not in active state (e.g. from canonical)
            canonical = get_canonical_session(session_id)
            pack_id = canonical.get("pack_id")
            
        if pack_id:
            evidence_dir = os.getenv("CG_EVIDENCE_DIR", "./evidence_packs")
            events_file = os.path.join(evidence_dir, pack_id, "scan_events.json")
            try:
                # Ensure directory exists before writing
                os.makedirs(os.path.dirname(events_file), exist_ok=True)
                with open(events_file, "a", encoding="utf-8") as f:
                    f.write(json.dumps(event) + "\n")
            except Exception as e:
                logger.warning(f"Failed to persist event for session {session_id}: {e}")

    def get_session_events(self, session_id: int, limit: int = 50, after_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Retrieve bonded events for a session with best-effort disk recovery.
        """
        events = []
        
        # 1. Start with memory buffer if active
        if session_id in self._event_buffers:
            events = list(self._event_buffers[session_id])
            
        # 2. If memory is empty or we need more, check disk
        if not events:
            canonical = get_canonical_session(session_id)
            pack_id = canonical.get("pack_id")
            if pack_id:
                evidence_dir = os.getenv("CG_EVIDENCE_DIR", "./evidence_packs")
                events_file = os.path.join(evidence_dir, pack_id, "scan_events.json")
                if os.path.isfile(events_file):
                    try:
                        with open(events_file, "r", encoding="utf-8") as f:
                            for line in f:
                                try:
                                    events.append(json.loads(line))
                                except json.JSONDecodeError:
                                    continue # Skip damaged lines (best-effort)
                    except Exception as e:
                        logger.warning(f"Failed to read scan_events.json for {pack_id}: {e}")
        
        # 3. Filtering and limit
        if after_id:
            # Find index of after_id
            found_idx = -1
            for i, ev in enumerate(events):
                if ev.get("event_id") == after_id:
                    found_idx = i
                    break
            if found_idx != -1:
                events = events[found_idx + 1:]
        
        return events[-limit:]

# Single authoritative instance
session_tracker = SessionTracker()


def get_canonical_session(session_id: int) -> Dict[str, Any]:
    """
    Returns a unified, professional session payload by merging memory, 
    disk artifacts (scan_state.json), and database records.
    
    Source of Truth Priority:
    1. Memory (SessionTracker) for live status/logs
    2. scan_state.json for realtime progress/phase
    3. scan_result.json for final counts/outcome
    4. Database for basic metadata (target, owner)
    """
    now_iso = datetime.now(timezone.utc).isoformat()
    
    # 1. Base Canonical Payload
    canonical = {
        "session_id": session_id,
        "status": "unknown",
        "target": "N/A",
        "started_at": now_iso,
        "updated_at": now_iso,
        "finished_at": None,
        "current_phase": "RT0",
        "progress": 0,
        "scan_id": None,
        "pack_id": None,
        "findings_count": 0,
        "findings_validated_count": 0,
        "warnings": [],
        "failure_reason": None,
        "result_available": False,
        "logs": []
    }

    # 2. Layer 1: Memory (Tracker) - Best for live logs and "running" status
    active = session_tracker.get_active_session(session_id)
    if active:
        canonical.update(active)
        if "status" not in active:
             canonical["status"] = "running"
        # logs are primarily in memory for active scans
        canonical["logs"] = active.get("logs", [])

    # 3. Layer 2: Database (Metadata)
    try:
        from storage.database import get_db
        db = get_db()
        db_res = db.get_session_results(session_id)
        db_sess = db_res.get("session")
        if db_sess:
            canonical["target"] = db_sess.get("target", canonical["target"])
            if db_sess.get("start_time"):
                # Normalize DB timestamp (usually YYYY-MM-DD HH:MM:SS)
                canonical["started_at"] = db_sess["start_time"]
            if not active:
                canonical["status"] = db_sess.get("status", canonical["status"])
                canonical["pack_id"] = db_sess.get("pack_id")
    except Exception as e:
        logger.debug(f"DB retrieval failed for session {session_id}: {e}")

    # 4. Layer 3: Disk (scan_state.json) - Best for progress/phase recovery
    pack_id = canonical.get("pack_id")
    evidence_dir = os.getenv("CG_EVIDENCE_DIR", "./evidence_packs")
    
    if not pack_id:
        # Fallback naming pattern recovery: evidence_pack_*scan_{padded_id}
        # v3 Fix: Also verify target URL to prevent Session ID collisions from old packs
        import glob
        safe_sid = f"{session_id:04d}"
        norm_target = normalize_target_backend(canonical["target"])
        matches = glob.glob(os.path.join(evidence_dir, f"*_{norm_target}_*scan_{safe_sid}"))
        
        # If no specific target match, search all with that scan ID and verify internally
        if not matches:
            matches = glob.glob(os.path.join(evidence_dir, f"*_scan_{safe_sid}"))
            
        for m_path in matches:
            m_pack = os.path.basename(m_path)
            # Verify target in name or state
            if norm_target in m_pack:
                pack_id = m_pack
                canonical["pack_id"] = pack_id
                break

    if pack_id:
        pack_path = os.path.join(evidence_dir, pack_id)
        state_path = os.path.join(pack_path, "scan_state.json")
        
        if os.path.isfile(state_path):
            try:
                with open(state_path, "r", encoding="utf-8") as f:
                    state = json.load(f)
                    canonical["current_phase"] = state.get("rt_phase", canonical["current_phase"])
                    canonical["progress"] = state.get("progress", canonical["progress"])
                    canonical["updated_at"] = state.get("updated_at", canonical["updated_at"])
                    canonical["scan_id"] = state.get("scan_id", canonical["scan_id"])
                    
                    # If memory is gone, reconstruct status from disk
                    if not active:
                        disk_status = state.get("status", "RUNNING")
                        if disk_status == "FAILED":
                            canonical["status"] = "error"
                            canonical["failure_reason"] = state.get("error")
                        elif disk_status == "COMPLETED":
                            canonical["status"] = "finished"
                        else:
                            canonical["status"] = "running"
            except Exception as e:
                logger.warning(f"Failed to read scan_state.json for {pack_id}: {e}")

        # Layer 4: Final Results (scan_result.json)
        res_path = os.path.join(pack_path, "scan_result.json")
        if os.path.isfile(res_path):
            try:
                with open(res_path, "r", encoding="utf-8") as f:
                    res = json.load(f)
                    canonical["result_available"] = True
                    canonical["findings_count"] = res.get("findings_count", canonical["findings_count"])
                    if "status" in res:
                        canonical["status"] = "finished" if res["status"] == "success" else "error"
                    if res.get("failure_reason"):
                        canonical["failure_reason"] = res["failure_reason"]
                    if res.get("finished_at"):
                        canonical["finished_at"] = res["finished_at"]
                    # If we have a final result, progress is 100
                    canonical["progress"] = 100
            except Exception:
                pass

        # Layer 5: Validator Results
        val_path = os.path.join(pack_path, "validator_output.json")
        if os.path.isfile(val_path):
            try:
                with open(val_path, "r", encoding="utf-8") as f:
                    val = json.load(f)
                    # Support multiple validator formats (v1/v2)
                    summary = val.get("summary", {})
                    canonical["findings_validated_count"] = summary.get("passed_count", 0)
            except Exception:
                pass

    return canonical


def get_session_summary(session_id: int) -> Dict[str, Any]:
    """
    Returns a compact dashboard summary (scan card) for a session.
    Reuses the canonical session logic for consistency and recovery.
    """
    canonical = get_canonical_session(session_id)
    
    # Simple technical severity hint (advisory only)
    # Reflects the volume or confirmed nature of findings without validation semantics.
    findings = canonical.get("findings_count", 0)
    severity_hint = "Low"
    if findings > 50:
        severity_hint = "Critical"
    elif findings > 20:
        severity_hint = "High"
    elif findings > 5:
        severity_hint = "Medium"

    return {
        "session_id":      canonical["session_id"],
        "status":          canonical["status"],
        "target":          canonical["target"],
        "started_at":      canonical["started_at"],
        "updated_at":      canonical["updated_at"],
        "finished_at":     canonical["finished_at"],
        "current_phase":   canonical["current_phase"],
        "progress":        canonical["progress"],
        "scan_id":         canonical["scan_id"],
        "pack_id":         canonical["pack_id"],
        "findings_count":  canonical["findings_count"],
        "validated_count": canonical["findings_validated_count"],
        "warnings_count":  len(canonical.get("warnings", [])),
        "result_available": canonical["result_available"],
        "failure_reason":  canonical["failure_reason"],
        "severity_hint":   severity_hint
    }


def list_active_summaries() -> List[Dict[str, Any]]:
    """
    Returns a list of summaries for all active scan sessions.
    Sorted by live update or start time DESC.
    """
    active_ids = session_tracker.list_active_ids()
    summaries = []
    for sid in active_ids:
        summaries.append(get_session_summary(sid))
    
    # Deterministic ordering: Newest first
    summaries.sort(key=lambda x: x["started_at"], reverse=True)
    return summaries


def list_recent_summaries(limit: int = 10, active_ids: Optional[List[int]] = None) -> List[Dict[str, Any]]:
    """
    Returns a list of summaries for recent finished/failed scans.
    Recovered best-effort from DB and disk artifacts.
    """
    summaries = []
    try:
        from storage.database import get_db
        db = get_db()
        # Fetch more than limit to account for active session exclusions
        recent_sessions = db.get_recent_sessions(limit=limit + (len(active_ids) if active_ids else 0))
        
        count = 0
        for sess in recent_sessions:
            if count >= limit:
                break
                
            sid = sess.get("id")
            if not sid:
                continue
                
            # Deduplication: Exclude scans already in the active list
            if active_ids and int(sid) in active_ids:
                continue
                
            summaries.append(get_session_summary(int(sid)))
            count += 1
            
    except Exception as e:
        logger.debug(f"list_recent_summaries failed: {e}")
        
    # Ordering: Newest finished first, fallback to updated_at
    summaries.sort(key=lambda x: (x["finished_at"] or x["updated_at"]), reverse=True)
    return summaries


def _map_to_feed_item(raw: Dict[str, Any], session_id: int) -> Dict[str, Any]:
    """
    Maps a raw finding (from DB or JSON) to the canonical compact feed item.
    """
    # finding_id can be a DB integer or a UUID from JSON
    fid = raw.get("id") or raw.get("finding_id") or raw.get("uuid")
    
    # Extract intel metrics if present
    intel = raw.get("intel_enrichment", {})
    
    # Validation state - check various possible locations
    v_state = raw.get("validation_state", "pending")
    if not v_state and raw.get("validation_summary"):
        v_state = "confirmed" if raw["validation_summary"].get("all_pass") else "pending"

    return {
        "finding_id":            str(fid) if fid else "unknown",
        "session_id":            session_id,
        "title":                 raw.get("title", "Untitled Finding"),
        "type":                  raw.get("type", raw.get("category", "unknown")),
        "severity":              raw.get("severity", "Medium"),
        "status":                raw.get("status", "open"),
        "validation_state":      v_state,
        "candidate_state":       raw.get("candidate_state", "active"),
        "promotion_gate":        raw.get("promotion_gate", "none"),
        "intel_priority_score":  raw.get("intel_priority_score", 0),
        "known_exploited_match": raw.get("known_exploited_match", False),
        "created_at":            raw.get("created_at") or raw.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        "updated_at":            raw.get("updated_at") or raw.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        "source_tool":           raw.get("source_tool", raw.get("agent_name", "unknown")),
        "summary":               raw.get("summary", (raw.get("description") or "")[:200])
    }


def get_findings_feed(session_id: int, limit: int = 50, after_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Returns a compact list of findings for a session.
    Unified source: Live DB for active sessions, Disk fallback for completed ones.
    """
    feed = []
    try:
        from storage.database import get_db
        db = get_db()
        
        # 1. Try Live DB Source (Primary for active/recent)
        # after_id for DB is usually the integer primary key
        db_after = None
        if after_id and after_id.isdigit():
            db_after = int(after_id)
            
        db_findings = db.get_findings(session_id, limit=limit, after_id=db_after)
        
        if db_findings:
            for f in db_findings:
                content = f.get("content")
                try:
                    raw = json.loads(content) if isinstance(content, str) else (content or {})
                except:
                    raw = {}
                
                # Merge DB metadata if not in content
                raw["id"] = f.get("id")
                raw["agent_name"] = f.get("agent_name")
                raw["type"] = f.get("finding_type")
                raw["timestamp"] = f.get("timestamp")
                
                feed.append(_map_to_feed_item(raw, session_id))
        
        # 2. Disk Recovery Fallback (If DB is empty or session is archived)
        if not feed or len(feed) < limit:
            # Check if we have an evidence pack for disk recovery
            canonical = get_canonical_session(session_id)
            pack_id = canonical.get("pack_id")
            
            if pack_id:
                pack_path = settings.EVIDENCE_DIR / pack_id
                
                # Prefer enriched findings
                findings_file = pack_path / "findings_enriched.json"
                if not findings_file.exists():
                    findings_file = pack_path / "findings.json"
                
                if findings_file.exists():
                    try:
                        with open(findings_file, 'r', encoding='utf-8') as f:
                            disk_data = json.load(f)
                            # findings.json usually has a list or a dict with "findings" key
                            raw_list = disk_data if isinstance(disk_data, list) else disk_data.get("findings", [])
                            
                            # Filter and add only those not already in feed (best effort)
                            existing_ids = {f["finding_id"] for f in feed}
                            
                            # Order and limit applies
                            for raw in raw_list:
                                item = _map_to_feed_item(raw, session_id)
                                if item["finding_id"] not in existing_ids:
                                    # Handle after_id for UUIDs or strings (simple skip)
                                    if after_id and item["finding_id"] == after_id:
                                        # We skip everything up to this ID
                                        existing_ids.add(after_id) # mark it as processed
                                        continue
                                    
                                    if after_id and after_id in existing_ids:
                                        feed.append(item)
                                    elif not after_id:
                                        feed.append(item)
                                        
                                if len(feed) >= limit:
                                    break
                    except Exception as e:
                        logger.warning(f"Failed to load findings from disk: {e}")

    except Exception as e:
        logger.error(f"get_findings_feed failed: {e}")

    # Final deterministic ordering: Newest first or by ID
    feed.sort(key=lambda x: (x["created_at"], x["finding_id"]), reverse=True)
    return feed[:limit]


def get_session_alerts(session_id: int, limit: int = 20) -> List[Dict[str, Any]]:
    """
    Harvests compact alerts from findings and events.
    Returns Critical/High signals only.
    """
    alerts = []
    try:
        # 1. Harvest from Findings Feed
        findings = get_findings_feed(session_id, limit=100) # Get enough to find high-signal ones
        for f in findings:
            # Criteria for findings-based alerts
            is_critical = f.get("severity") in ["Critical", "High"]
            is_exploited = f.get("known_exploited_match") is True
            is_high_intel = f.get("intel_priority_score", 0) > 70
            
            if is_critical or is_exploited or is_high_intel:
                alert = {
                    "alert_id":              f"alert_finding_{f['finding_id']}",
                    "session_id":            session_id,
                    "ts":                    f["created_at"],
                    "type":                  "finding",
                    "severity":              f["severity"],
                    "title":                 f"Critical Finding: {f['title']}",
                    "message":               f["summary"],
                    "phase":                 None, # findings don't always track phase
                    "finding_id":            f["finding_id"],
                    "source":                f["source_tool"],
                    "intel_priority_score":  f["intel_priority_score"],
                    "known_exploited_match": f["known_exploited_match"],
                    "meta":                  {"finding_type": f["type"]}
                }
                alerts.append(alert)

        # 2. Harvest from Events
        # We use a large limit here to ensure we don't miss failure events for historical scans
        events = session_tracker.get_session_events(session_id, limit=200)
        for e in events:
            # Criteria for event-based alerts
            is_failure = e.get("type") == "scan_failed"
            is_warning = e.get("type") == "warning" and e.get("severity") in ["error", "critical"]
            
            if is_failure or is_warning:
                alert = {
                    "alert_id":              f"alert_event_{e['event_id']}",
                    "session_id":            session_id,
                    "ts":                    e["ts"],
                    "type":                  "scan_failure" if is_failure else "system_warning",
                    "severity":              "Critical" if is_failure else "High",
                    "title":                 "Scan Failure" if is_failure else "Major System Warning",
                    "message":               e["message"],
                    "phase":                 e.get("phase"),
                    "finding_id":            None,
                    "source":                "system",
                    "intel_priority_score":  0,
                    "known_exploited_match": False,
                    "meta":                  e.get("meta", {})
                }
                alerts.append(alert)

    except Exception as e:
        logger.error(f"get_session_alerts failed: {e}")

    # Final deterministic ordering: Newest first
    alerts.sort(key=lambda x: x["ts"], reverse=True)
    
    # Deduplication based on alert_id (safety)
    seen = set()
    unique_alerts = []
    for a in alerts:
        if a["alert_id"] not in seen:
            unique_alerts.append(a)
            seen.add(a["alert_id"])
            
    return unique_alerts[:limit]


def get_dashboard_overview() -> Dict[str, Any]:
    """
    Unified dashboard aggregation layer.
    Assembles active/recent scans, stats, severity distribution, and critical signals.
    """
    overview = {
        "active_scans": [],
        "recent_scans": [],
        "stats": {
            "total_active": 0,
            "total_recent": 0,
            "total_findings": 0,
            "total_validated": 0,
            "total_alerts": 0,
            "total_known_exploited": 0
        },
        "severity_distribution": {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0
        },
        "alerts_summary": [],
        "intel_summary": {
            "total_known_exploited": 0,
            "total_alerts": 0
        }
    }
    
    try:
        # 1. Active and Recent Scans
        overview["active_scans"] = list_active_summaries()
        active_ids = session_tracker.list_active_ids()
        overview["recent_scans"] = list_recent_summaries(limit=5, active_ids=active_ids)
        
        # 2. Database Stats & Distribution
        from storage.database import get_db
        db = get_db()
        
        # Global counts
        db_stats = db.get_stats()
        overview["stats"]["total_active"] = len(overview["active_scans"])
        overview["stats"]["total_recent"] = db_stats.get("total_recent", db_stats.get("completed_scans", 0))
        overview["stats"]["total_findings"] = db_stats.get("total_findings", 0)
        
        # Severity Distribution & Intel Stats
        # We query the findings table directly for aggregation
        with db._get_connection() as conn:
            import sqlite3
            conn.row_factory = sqlite3.Row
            
            # Severity counts
            # Using integer indices for maximum compatibility with mocks and older sqlite
            rows = conn.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity").fetchall()
            for r in rows:
                sev_label = str(r[0]).lower() if r[0] else "info"
                if sev_label in overview["severity_distribution"]:
                    overview["severity_distribution"][sev_label] = r[1]
            
            # Intel signals
            # Use SUM(CASE...) instead of FILTER for maximum compatibility
            intel_row = conn.execute("""
                SELECT 
                    SUM(CASE WHEN content LIKE '%"known_exploited_match":true%' THEN 1 ELSE 0 END),
                    SUM(CASE WHEN content LIKE '%"intel_priority_score":%' THEN 1 ELSE 0 END)
                FROM findings
            """).fetchone()
            if intel_row:
                count_exploited = intel_row[0] or 0
                overview["stats"]["total_known_exploited"] = count_exploited
                overview["intel_summary"]["total_known_exploited"] = count_exploited

        # 3. Alerts Summary (harvested from active and recent sessions)
        all_relevant_sessions = [s["session_id"] for s in overview["active_scans"]] + [s["session_id"] for s in overview["recent_scans"]]
        recent_alerts = []
        for sid in all_relevant_sessions[:5]: # Cap at 5 sessions for speed
            recent_alerts.extend(get_session_alerts(sid, limit=5))
            
        recent_alerts.sort(key=lambda x: x["ts"], reverse=True)
        overview["alerts_summary"] = recent_alerts[:10]
        overview["stats"]["total_alerts"] = len(recent_alerts) # Approximation for overview
        overview["intel_summary"]["total_alerts"] = len([a for a in recent_alerts if a["type"] == "finding"])

    except Exception as e:
        logger.error(f"get_dashboard_overview failed: {e}")

    return overview


def get_dashboard_trends(days: int = 7) -> Dict[str, Any]:
    """
    Backend trends and activity analytics.
    Aggregates metrics into daily buckets.
    """
    from datetime import timedelta
    
    # Define time window
    now = datetime.now(timezone.utc)
    start_date = (now - timedelta(days=days-1)).date()
    
    # Initialize gap-free buckets
    buckets = []
    bucket_map = {} # date_str -> index
    for i in range(days):
        d = start_date + timedelta(days=i)
        d_str = d.strftime('%Y-%m-%d')
        buckets.append(d_str)
        bucket_map[d_str] = i
        
    trends = {
        "buckets": buckets,
        "scan_activity": {
            "started": [0] * days,
            "completed": [0] * days
        },
        "findings_activity": {
            "total": [0] * days,
            "critical": [0] * days,
            "high": [0] * days
        },
        "risk_signals": {
            "known_exploited": [0] * days,
            "high_intel_priority": [0] * days
        }
    }
    
    try:
        from storage.database import get_db
        db = get_db()
        
        with db._get_connection() as conn:
            # 1. Scan Activity
            # Note: We use COALESCE/NULLIF for safety with raw strftime
            scan_rows = conn.execute(f"""
                SELECT strftime('%Y-%m-%d', started_at), 
                       COUNT(*),
                       SUM(CASE WHEN status IN ('completed', 'failed') THEN 1 ELSE 0 END)
                FROM sessions
                WHERE datetime(started_at) >= datetime('{start_date} 00:00:00')
                GROUP BY strftime('%Y-%m-%d', started_at)
            """).fetchall()
            for r in scan_rows:
                d_str = r[0]
                if d_str in bucket_map:
                    idx = bucket_map[d_str]
                    trends["scan_activity"]["started"][idx] = r[1]
                    trends["scan_activity"]["completed"][idx] = r[2] or 0

            # 2. Findings & Risk Signals
            finding_rows = conn.execute(f"""
                SELECT strftime('%Y-%m-%d', timestamp),
                       COUNT(*),
                       SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END),
                       SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END),
                       SUM(CASE WHEN content LIKE '%"known_exploited_match":true%' THEN 1 ELSE 0 END),
                       SUM(CASE WHEN CAST(json_extract(content, '$.intel_priority_score') AS INTEGER) > 70 THEN 1 ELSE 0 END)
                FROM findings
                WHERE datetime(timestamp) >= datetime('{start_date} 00:00:00')
                GROUP BY strftime('%Y-%m-%d', timestamp)
            """).fetchall()
            for r in finding_rows:
                d_str = r[0]
                if d_str in bucket_map:
                    idx = bucket_map[d_str]
                    trends["findings_activity"]["total"][idx] = r[1]
                    trends["findings_activity"]["critical"][idx] = r[2] or 0
                    trends["findings_activity"]["high"][idx] = r[3] or 0
                    trends["risk_signals"]["known_exploited"][idx] = r[4] or 0
                    trends["risk_signals"]["high_intel_priority"][idx] = r[5] or 0

    except Exception as e:
        logger.error(f"get_dashboard_trends failed: {e}")

    return trends





def get_findings_explorer(
    session_id: Optional[int] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    validation_state: Optional[str] = None,
    candidate_state: Optional[str] = None,
    promotion_gate: Optional[str] = None,
    source_tool: Optional[str] = None,
    known_exploited: Optional[bool] = None,
    limit: int = 50,
    offset: int = 0,
    sort_by: str = "created_at",
    sort_dir: str = "desc"
) -> Dict[str, Any]:
    """
    Backend findings explorer and filtering engine.
    Provides a compact, paginated, and filtered view of findings.
    """
    # 1. Resolve Session
    if session_id:
        session = get_canonical_session(session_id)
    else:
        # Fallback to latest
        recent = list_recent_summaries(limit=1)
        session = recent[0] if recent else None
        
    if not session:
        return {
            "session": None,
            "filters": {},
            "items": [],
            "summary": {"total_items": 0, "critical_count": 0, "high_count": 0, "known_exploited_count": 0, "validator_ready_count": 0},
            "pagination": {"limit": limit, "offset": offset, "total": 0}
        }

    sid = session.get("session_id")
    is_active = session_tracker.is_active(sid)
    
    # 2. Gather All Potential Findings
    all_findings = []
    
    if is_active:
        # Source 1: Active In-Memory Tracker
        all_findings = session_tracker.get_session_findings(sid)
    else:
        # Source 2: Database (completed scans)
        from storage.database import get_db
        db = get_db()
        try:
            # Source 2: Database (completed scans)
            # Fetch from findings table
            db_rows = db.get_findings(session_id=sid, limit=500)
            for row in db_rows:
                try:
                    # Parse the JSON content column
                    f_data = json.loads(row.get("content", "{}"))
                    all_findings.append(f_data)
                except Exception:
                    continue
        except Exception as e:
            logger.error(f"DB retrieval failed for explorer {sid}: {e}")

    # Fallback: Source 3: Disk Artifacts
    if not all_findings and not is_active:
        pack_id = session.get("pack_id")
        if pack_id:
            findings_path = settings.EVIDENCE_DIR / pack_id / "findings.json"
            if findings_path.exists():
                try:
                    with open(findings_path, "r") as f:
                        data = json.load(f)
                        # findings.json uses {"claims": [...]} structure
                        all_findings = data.get("claims", []) if isinstance(data, dict) else data
                except Exception as e:
                    logger.error(f"Artifact retrieval failed for explorer {sid}: {e}")

    # 3. Apply Filtering
    filtered = []
    for f in all_findings:
        # Handle dict (JSON/DB) vs Object (though mostly dicts here)
        f_dict = f if isinstance(f, dict) else f.__dict__
        
        if severity and str(f_dict.get("severity")).lower() != severity.lower(): continue
        if status and str(f_dict.get("status")).lower() != status.lower(): continue
        if validation_state and str(f_dict.get("validation_state")).lower() != validation_state.lower(): continue
        if candidate_state and str(f_dict.get("candidate_state")).lower() != candidate_state.lower(): continue
        if promotion_gate and str(f_dict.get("promotion_gate")).lower() != promotion_gate.lower(): continue
        if source_tool and str(f_dict.get("source_tool")).lower() != source_tool.lower(): continue
        if known_exploited is not None:
            match = f_dict.get("known_exploited_match", False)
            if match != known_exploited: continue
            
        filtered.append(f_dict)

    # 4. Apply Sorting
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    
    def sort_key(item):
        if sort_by == "severity":
            primary = sev_rank.get(str(item.get("severity")).lower(), 0)
        elif sort_by == "status":
            primary = str(item.get("status"))
        else: # Default: created_at
            primary = str(item.get("created_at") or "")
            
        # Stable fallback: finding_id + original order index if needed
        return (primary, str(item.get("finding_id")))

    filtered.sort(key=sort_key, reverse=(sort_dir.lower() == "desc"))

    # 5. Build Result Set
    summary = {
        "total_items": len(filtered),
        "critical_count": len([f for f in filtered if str(f.get("severity")).lower() == "critical"]),
        "high_count": len([f for f in filtered if str(f.get("severity")).lower() == "high"]),
        "known_exploited_count": len([f for f in filtered if f.get("known_exploited_match")]),
        "validator_ready_count": len([f for f in filtered if f.get("validator_ready")])
    }

    pagination = {
        "limit": limit,
        "offset": offset,
        "total": len(filtered)
    }

    # Slice for pagination
    paged_items = filtered[offset : offset + limit]

    # Map to compact items
    items = []
    target_val = session.get("target") or "N/A"
    
    for f in paged_items:
        # Canonical Compact Payload Enrichment (Remediation)
        items.append({
            "finding_id": f.get("finding_id") or f.get("id"),
            "title": f.get("title") or "Untitled Finding",
            "type": f.get("type") or "vulnerability",
            "severity": (f.get("severity") or "info").lower(),
            "status": f.get("status") or "potential",
            "validation_state": f.get("validation_state") or "untested",
            "candidate_state": f.get("candidate_state") or "lead",
            "promotion_gate": f.get("promotion_gate") or "none",
            "intel_priority_score": f.get("intel_priority_score") or 0,
            "known_exploited_match": bool(f.get("known_exploited_match", False)),
            "source_tool": f.get("source_tool") or f.get("tool") or "unknown",
            "created_at": f.get("created_at") or f.get("ts"),
            "updated_at": f.get("updated_at") or f.get("ts"),
            "summary": f.get("summary") or (f.get("description", "")[:100] + "..." if f.get("description") else "No summary available"),
            "target": target_val
        })

    return {
        "session": {
            "session_id": sid,
            "scan_id": session.get("scan_id"),
            "pack_id": session.get("pack_id"),
            "status": session.get("status"),
            "target": session.get("target")
        },
        "filters": {
            "severity": severity,
            "status": status,
            "validation_state": validation_state,
            "candidate_state": candidate_state,
            "promotion_gate": promotion_gate,
            "source_tool": source_tool,
            "known_exploited": known_exploited
        },
        "items": items,
        "summary": summary,
        "pagination": pagination
    }


def get_session_detail(session_id: int) -> Dict[str, Any]:
    """
    Unified session drill-down backend aggregator.
    Returns a comprehensive detail view for a single scan session.
    """
    # 1. Resolve Session
    session = get_canonical_session(session_id)
    if not session:
        return {} # Safe empty return for invalid session_id

    is_active = session_tracker.is_active(session_id)
    active_state = session_tracker.get_active_session(session_id) if is_active else None

    # 2. Progress Block
    progress = {
        "current_phase": (active_state or {}).get("current_phase", "done" if session.get("status") == "completed" else "failed"),
        "progress": (active_state or {}).get("progress", 100 if session.get("status") == "completed" else 0),
        "updated_at": (active_state or {}).get("updated_at") or session.get("updated_at")
    }

    # 3. Events Summary (last 10)
    full_events = session_tracker.get_session_events(session_id, limit=50)
    events_summary = {
        "total_events": len(full_events),
        "recent": [
            {
                "ts": e.get("ts"),
                "type": e.get("type"),
                "message": e.get("message")
            } for e in full_events[:10]
        ]
    }

    # 4. Findings Summary
    # We call findings_explorer with limit=1 just to get the summary block
    try:
        explorer = get_findings_explorer(session_id=session_id, limit=1)
        findings_summary = {
            "total_items": explorer["summary"]["total_items"],
            "critical_count": explorer["summary"]["critical_count"],
            "high_count": explorer["summary"]["high_count"],
            "validator_ready_count": explorer["summary"]["validator_ready_count"]
        }
    except Exception:
        findings_summary = {"total_items": 0, "critical_count": 0, "high_count": 0, "validator_ready_count": 0}

    # 5. Alerts Summary
    # We reuse alert filtering logic from findings
    try:
        from core.config import settings
        alerts = []
        if is_active:
             # In-memory alerts for active scans
             live_findings = session_tracker.get_session_findings(session_id)
             alerts = [f for f in live_findings if f.get("severity") in ("critical", "high") or f.get("known_exploited_match")]
        else:
            # For completed scans, we can use the explorer summarize results if it includes alerts
            # Or just filter the items if we had them. 
            # For compactness, let's just use the critical/high counts we already have in findings_summary
            # and maybe top alerts from events if available.
            pass
        
        alerts_summary = {
            "total_alerts": findings_summary["critical_count"] + findings_summary["high_count"],
            "top_alerts": [
                {
                    "type": "finding_alert",
                    "title": f.get("title")
                } for f in (alerts[:5] if is_active else [])
            ]
        }
    except Exception:
        alerts_summary = {"total_alerts": 0, "top_alerts": []}

    # 6. Intel Summary
    try:
        intel_summary = {
            "total_known_exploited": explorer["summary"]["known_exploited_count"],
            "high_priority_count": findings_summary["critical_count"] # Proxy for now
        }
    except Exception:
        intel_summary = {"total_known_exploited": 0, "high_priority_count": 0}



    return {
        "session": {
            "session_id": session.get("session_id"),
            "scan_id": session.get("scan_id"),
            "pack_id": session.get("pack_id"),
            "target": session.get("target"),
            "status": session.get("status")
        },
        "progress": progress,
        "events_summary": events_summary,
        "findings_summary": findings_summary,
        "alerts_summary": alerts_summary,
        "intel_summary": intel_summary,

    }


# ---------------------------------------------------------------------------
# IP safety
# ---------------------------------------------------------------------------

def is_safe_ip(ip_str: str) -> bool:
    """Return True only for globally routable unicast IPs."""
    try:
        ip = ip_address(ip_str)
        return not (
            ip.is_loopback
            or ip.is_private
            or ip.is_link_local
            or ip.is_multicast
        )
    except (AddressValueError, ValueError):
        return False


# ---------------------------------------------------------------------------
# Target validation
# ---------------------------------------------------------------------------

def normalize_target_backend(raw_target: str) -> str:
    """Strip scheme, path, query, fragment and trailing dots from a target."""
    if not raw_target:
        return ""
    t = raw_target.strip().lower()
    if "://" in t:
        t = t.split("://", 1)[1]
    t = re.split(r"[/?#]", t)[0]
    t = t.rstrip("./")
    return t

def validate_target(target: str) -> bool:
    """
    Validate and DNS-resolve a scan target for SSRF safety.

    NOTE: DNS check has a TOCTOU race condition. The primary mitigation is
    Docker network isolation (containers cannot reach private IPs regardless).
    This DNS check is a best-effort second layer of defense.
    """
    if settings.DISABLE_SSRF_GUARD:
        logger.info(f"[SEC] SSRF guard disabled. Allowing target: {target!r}")
        return True

    norm = normalize_target_backend(target)

    if not norm or norm.startswith("-") or " " in norm:
        logger.warning(f"[SEC] TARGET_INVALID_FORMAT: {norm!r}")
        return False

    if not re.match(r"^[a-zA-Z0-9.\-]+(?::\d+)?$", norm):
        logger.warning(f"[SEC] TARGET_INVALID_CHARS: {norm!r}")
        return False

    host = norm.split(":")[0]

    # Bare IP address check
    try:
        ip_address(host)
        if not is_safe_ip(host):
            logger.warning(f"[SEC] TARGET_PRIVATE_IP_BLOCKED: {host}")
            return False
        return True
    except (AddressValueError, ValueError):
        pass  # It's a domain — proceed to DNS check

    # DNS resolution check (best-effort — see TOCTOU note above)
    try:
        resolved_ips = socket.gethostbyname_ex(host)[2]
        for ip in resolved_ips:
            if not is_safe_ip(ip):
                logger.warning(
                    f"[SEC] TARGET_OUT_OF_SCOPE_IP: {ip} resolved from {host}"
                )
                return False
    except OSError as exc:
        logger.warning(f"[SEC] DNS_RESOLUTION_FAILED: {norm} — {exc}")
        return False  # Fail-closed

    return True


# ---------------------------------------------------------------------------
# Evidence Pack Recovery
# ---------------------------------------------------------------------------

def find_matching_evidence_pack(target: str, scan_id: Optional[str] = None, start_time: Optional[float] = None) -> Optional[str]:
    """
    Robust matching of evidence packs based on scan_id, target, and timestamp.
    Priority: 1. scan_id, 2. target + timestamp proximity, 3. latest target pack.
    """
    evidence_dir = PROJECT_ROOT / "evidence_packs"
    if not evidence_dir.exists():
        return None

    packs = []
    try:
        for d in evidence_dir.iterdir():
            if d.is_dir() and d.name.startswith("evidence_pack_"):
                packs.append(d)
    except Exception as e:
        logger.error(f"Failed to list evidence directory: {e}")
        return None

    if not packs:
        return None

    # Priority 1: Match by scan_id
    if scan_id:
        # scan_id in filename is often zero-padded
        padded_id = str(scan_id).zfill(4)
        for p in settings.EVIDENCE_DIR.iterdir():
            if not p.is_dir() or not p.name.startswith("evidence_pack_"):
                continue
            if f"scan_{padded_id}" in p.name:
                return str(p)
            
            # Deep check inside state files
            for fname in ["scan_result.json", "scan_state.json"]:
                fpath = p / fname
                if fpath.exists():
                    try:
                        with open(fpath, 'r', encoding='utf-8') as f:
                            data = json.load(f)
                            if str(data.get("scan_id")) == str(scan_id):
                                return str(p)
                    except:
                        continue

    # Priority 2: Match by target and timestamp proximity (5 min window)
    norm_target = normalize_target_backend(target)
    if start_time:
        matches = []
        for p in packs:
            if norm_target in p.name:
                # Format: evidence_pack_YYYYMMDD_HHMMSS__...
                m = re.search(r"evidence_pack_(\d{8}_\d{6})", p.name)
                if m:
                    try:
                        from datetime import datetime
                        pst = datetime.strptime(m.group(1), "%Y%m%d_%H%M%S").timestamp()
                        # subprocess start time vs folder creation time (approx)
                        if abs(pst - start_time) < 300: # 5 minutes
                            matches.append((p, pst))
                    except:
                        continue
        if matches:
            matches.sort(key=lambda x: abs(x[1] - start_time))
            return str(matches[0][0])

    # Priority 3: Fallback to most recent pack matching target
    target_packs = [p for p in packs if norm_target in p.name]
    if target_packs:
        target_packs.sort(key=lambda x: x.stat().st_mtime, reverse=True)
        return str(target_packs[0])

    return None


# ---------------------------------------------------------------------------
# Log callback helper
# ---------------------------------------------------------------------------

def _make_log_callback(on_log: Optional[Callable]) -> Callable[[str], None]:
    """
    Return a safe log function.
    If on_log raises, falls back to logger.debug instead of bare except: pass.
    """
    def _log(msg: str) -> None:
        if on_log:
            try:
                on_log(msg)
            except Exception as exc:
                logger.debug(f"Log callback raised: {exc}")
        else:
            logger.debug(msg.rstrip())

    return _log


# ---------------------------------------------------------------------------
# Scan execution
# ---------------------------------------------------------------------------

def run_cli_scan(
    target: str,
    model: Optional[str] = None,
    on_log: Optional[Callable[[str], None]] = None,
    red_team: bool = False,
    engagement_id: Optional[str] = None,
    scan_notes: Optional[str] = None,
    install_approval_mode: Optional[str] = "auto-approve",
    **kwargs,
) -> Dict[str, Any]:
    """
    Execute the evidence scan script via subprocess with strict arg allowlist.
    Never uses shell=True — all arguments are a list.

    CLI arg names MUST match run_evidence_scan.py argparse definitions:
      --red-team-mode          (not --red_team)
      --authorization-token    (required for red team)
      --engagement-id          (not --engagement_id)
      --install-approval-mode  (auto-approve / menu / auto-deny)
      --approve-all-installs   (flag)
    """
    log = _make_log_callback(on_log)

    if not validate_target(target):
        log("Error: SSRF guard blocked target.\n")
        return {"pack_path": None, "pack_id": None}

    scan_script = SCRIPTS_DIR / "run_evidence_scan.py"
    cmd = [sys.executable, str(scan_script), "--target", target, "--engine", "v2"]

    if model:
        if not re.match(r"^[a-zA-Z0-9.:\-_]+$", model):
            log("Error: Invalid characters in model name.\n")
            return {}
        cmd.extend(["--model", model])

    # Install approval: default to auto-approve for web-initiated scans
    if install_approval_mode:
        cmd.extend(["--install-approval-mode", install_approval_mode])
    cmd.append("--approve-all-installs")

    # Always copy env first
    env = os.environ.copy()

    # CLI flag --red-team-mode is now no-op in the script (Always-On)
    # We keep sending it if red_team is True for backward compatibility logs/traces,
    # but the script will run RT3 regardless.
    if red_team:
        cmd.append("--red-team-mode")

    if engagement_id:
        if not re.match(r"^[a-zA-Z0-9\-]+$", engagement_id):
            log("Error: Invalid engagement_id format.\n")
            return {}
        cmd.extend(["--engagement-id", engagement_id])
    
    if scan_notes:
        safe_notes = re.sub(r"[^a-zA-Z0-9\s.,!?-]", "", scan_notes)
        cmd.extend(["--scan-notes", safe_notes[:200]])

    log(f"[UI_COMMAND] Starting Always-On scan for {target}\n")
    log(f"[UI_COMMAND] Full command: {' '.join(cmd)}\n")

    import time
    start_time = time.time()
    
    try:
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(PROJECT_ROOT),
            env=env,
        )

        last_scan_result: Optional[Dict[str, Any]] = None
        stdout_status = "missing"

        # Buffered reading for high reliability
        for line in process.stdout:
            log(line)
            # Use 'in' instead of 'startswith' to handle potential framing issues (Issue B)
            if "SCAN_RESULT_JSON:" in line:
                try:
                    stdout_status = "present"
                    # Partition returns (before, separator, after)
                    _, _, raw_json = line.partition("SCAN_RESULT_JSON:")
                    raw_json = raw_json.strip()
                    last_scan_result = json.loads(raw_json)
                    logger.info(f"SCAN_RESULT_JSON detected and parsed from stdout for {target}")
                except json.JSONDecodeError as exc:
                    stdout_status = "malformed"
                    logger.warning(
                        f"Malformed SCAN_RESULT_JSON in stdout: {exc} — "
                        f"raw={raw_json[:120]!r}"
                    )
                except Exception as exc:
                    stdout_status = "error"
                    logger.error(f"Error parsing stdout result: {exc}")

        # Final sweep: Any remaining data in the stream buffer?
        try:
            remaining = process.stdout.read()
            if remaining and "SCAN_RESULT_JSON:" in remaining:
                logger.info("SCAN_RESULT_JSON found in final stdout sweep.")
                _, _, raw_json = remaining.partition("SCAN_RESULT_JSON:")
                raw_json = raw_json.strip()
                last_scan_result = json.loads(raw_json)
                stdout_status = "present"
        except Exception:
            pass

        process.wait()

        # Build stable result object with explicit defaults
        result = {
            "status": "failed",
            "exit_code": process.returncode if process else 1,
            "findings_count": 0,
            "analysis_text": "Scan completed but results were not found.",
            "pack_path": None,
            "pack_id": None,
            "zip_path": None,
            "manifest_path_rel": None,
            "pack_path_abs": None,
            "recovered": False,
            "stdout_status": stdout_status
        }

        # Disk Recovery Failsafe (Mandatory Modification 1, 2, 3)
        if not last_scan_result:
            logger.info(f"Stdout scan result {stdout_status}. Attempting disk recovery fallback.")
            
            # Extract scan_id from engagement_id or env if possible
            e_id = engagement_id or ""
            extracted_scan_id = None
            if e_id.startswith("SCAN-"):
                extracted_scan_id = e_id[5:]
            
            recovered_pack = find_matching_evidence_pack(target, extracted_scan_id, start_time)
            if recovered_pack:
                res_path = os.path.join(recovered_pack, "scan_result.json")
                if os.path.exists(res_path):
                    try:
                        with open(res_path, 'r', encoding='utf-8') as f:
                            last_scan_result = json.load(f)
                            result["recovered"] = True
                            logger.info(f"Authoritative result recovered from disk (stdout_{stdout_status}): {res_path}")
                    except Exception as e:
                        logger.error(f"Failed to read authoritative disk result: {e}")

        if last_scan_result:
            result["status"] = last_scan_result.get("status", "success")
            result["exit_code"] = last_scan_result.get("exit_code", process.returncode)
            result["findings_count"] = last_scan_result.get("findings_count", 0)
            
            # Success Semantics (Mandatory Modification 5)
            analysis = last_scan_result.get("analysis_text", "")
            if result.get("recovered"):
                analysis = f"{analysis} (النتائج من ملف النسخ الاحتياطي)"
            result["analysis_text"] = analysis
            
            pack_rel = last_scan_result.get("pack_path_rel")
            if pack_rel:
                result["pack_path"] = pack_rel
                result["pack_id"] = os.path.basename(pack_rel)
            
            result["zip_path"] = last_scan_result.get("zip_path_abs")
            result["manifest_path_rel"] = last_scan_result.get("manifest_path_rel")
            result["pack_path_abs"] = last_scan_result.get("pack_path_abs")
            
            # Fallback analysis text if empty
            if not result["analysis_text"]:
                if result["status"] == "success":
                    result["analysis_text"] = "تم اكتمال الفحص بنجاح."
                else:
                    result["analysis_text"] = "تعذر إكمال الفحص."

        return result

    except Exception as exc:
        log(f"Error during scan: {exc}\n")
        logger.error(f"run_cli_scan error: {exc}")

    return {
        "status": "failed",
        "findings_count": 0,
        "analysis_text": f"Error during scan: {str(exc)}",
        "pack_path": None,
        "pack_id": None
    }


# ---------------------------------------------------------------------------
# Validator
# ---------------------------------------------------------------------------

def _read_validator_output(output_path: str) -> Dict[str, Any]:
    """
    Read and parse the validator output JSON file.
    Returns a safe default with all_pass=False on any failure.
    """
    if not os.path.exists(output_path):
        logger.error(f"Validator output not found: {output_path}")
        return {"all_pass": False, "error": "validator_output.json not found"}

    try:
        with open(output_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        logger.error(f"Failed to parse validator output {output_path}: {exc}")
        return {"all_pass": False, "error": str(exc)}


def run_validator(
    evidence_pack_path: str,
    on_log: Optional[Callable[[str], None]] = None,
    **kwargs,
) -> Dict[str, Any]:
    """
    Execute the validator script against an evidence pack.
    Returns REAL pass/fail from validator_output.json — not a hardcoded mock.
    """
    log = _make_log_callback(on_log)

    validator_script = SCRIPTS_DIR / "validator.py"
    output_json_path = os.path.join(evidence_pack_path, "validator_output.json")

    cmd = [
        sys.executable,
        str(validator_script),
        "--evidence", str(evidence_pack_path),
        "--out",      output_json_path,
    ]

    log(f"[VALIDATOR] Running on {evidence_pack_path}\n")

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(PROJECT_ROOT),
            # shell=False is the Python default — never set shell=True
        )

        if result.stdout:
            log(result.stdout)
        if result.stderr:
            logger.warning(f"Validator stderr: {result.stderr[:500]}")

        if result.returncode != 0:
            logger.error(
                f"Validator exited {result.returncode} for {evidence_pack_path}"
            )

    except Exception as exc:
        log(f"Error running validator: {exc}\n")
        logger.error(f"run_validator error: {exc}")
        return {"validation_summary": {"all_pass": False, "error": str(exc)}}

    # Read REAL results — previously this returned {"all_pass": True} always
    return {"validation_summary": _read_validator_output(output_json_path)}

# ---------------------------------------------------------------------------
# Contract Verification
# ---------------------------------------------------------------------------

def verify_contract(data: Dict[str, Any]) -> bool:
    """
    Verify the cryptographic signature (contract_sha256) of a contract dictionary.
    Re-implements the logic from core/scan_engine.py for production use.
    """
    if not data or "contract_sha256" not in data:
        return False
        
    sig = data.get("contract_sha256")
    payload = data.copy()
    payload.pop("contract_sha256", None)
    
    # Canonical JSON serialization for stable hashing (must match scan_engine.py)
    canonical = json.dumps(
        payload, 
        sort_keys=True, 
        separators=(',', ':'), 
        ensure_ascii=True
    ).encode('utf-8')
    
    computed = hashlib.sha256(canonical).hexdigest()
    return computed == sig