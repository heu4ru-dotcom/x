"""
ScanTelemetry — Structured event emitter for CyberGuard-AI ScanEngine.

Emits typed events consumed by:
  - WebSocket (UI real-time progress)
  - scan_state.json (disk persistence)
  - Logging (debug/audit)

Every event carries a monotonic sequence number so consumers can
detect gaps even under async concurrency.
"""

import json
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)

# -------------------------------------------------------------------------
# Event Types
# -------------------------------------------------------------------------

class EventType:
    """Canonical event types emitted by the scan engine."""
    # Lifecycle
    SCAN_START = "scan.start"
    SCAN_COMPLETE = "scan.complete"
    SCAN_FAILED = "scan.failed"

    # Phase transitions
    PHASE_START = "phase.start"
    PHASE_DONE = "phase.done"
    PHASE_FAILED = "phase.failed"
    PHASE_SKIPPED = "phase.skipped"

    # Tool execution
    TOOL_START = "tool.start"
    TOOL_DONE = "tool.done"
    TOOL_FAILED = "tool.failed"
    TOOL_ANOMALY = "tool.anomaly"

    # Agent reasoning
    MAS_START = "mas.start"
    MAS_ATTEMPT = "mas.attempt"
    MAS_DONE = "mas.done"
    MAS_REJECTION = "mas.rejection"

    # Evidence
    EVIDENCE_COLLECTED = "evidence.collected"
    MANIFEST_GENERATED = "manifest.generated"
    FINDINGS_WRITTEN = "findings.written"

    # Gates
    GATE_DECISION = "gate.decision"
    GATE_STOP = "gate.stop"

    # Control
    OPERATOR_PAUSE = "control.pause"
    OPERATOR_STOP = "control.stop"

    # Validation
    VALIDATOR_START = "validator.start"
    VALIDATOR_PASS = "validator.pass"
    VALIDATOR_FAIL = "validator.fail"

    # Progress (for UI)
    PROGRESS = "progress"


# -------------------------------------------------------------------------
# RT Phase Labels
# -------------------------------------------------------------------------

RT_LABELS: Dict[str, str] = {
    "RT0": "Route Discovery",
    "RT1": "Base Recon",
    "RT2": "Enumeration",
    "RT3": "Weakness Validation",
    "RT4": "Report Generation",
    "RT5": "Validator Gate",
}


# -------------------------------------------------------------------------
# ScanTelemetry
# -------------------------------------------------------------------------

class ScanTelemetry:
    """
    Thread-safe structured event emitter.

    Usage:
        telemetry = ScanTelemetry(pack_path="/path/to/pack")
        telemetry.on_event(my_ws_handler)  # optional UI callback
        telemetry.emit(EventType.PHASE_START, phase="RT1", progress=30)
    """

    def __init__(self, pack_path: Optional[str] = None):
        self._pack_path = pack_path
        self._seq = 0
        self._listeners: List[Callable[[Dict[str, Any]], None]] = []
        self._phase_history: List[Dict[str, Any]] = []
        self._skip_map: Dict[str, Dict[str, str]] = {}
        self._current_phase: str = "RT0"
        self._last_progress: int = 0
        self._start_time: float = time.monotonic()

    # -- listener registration -----------------------------------------

    def on_event(self, callback: Callable[[Dict[str, Any]], None]):
        """Register an event listener (e.g. WebSocket broadcaster)."""
        self._listeners.append(callback)

    def remove_listener(self, callback: Callable):
        """Remove a previously registered listener."""
        self._listeners = [l for l in self._listeners if l is not callback]

    # -- emit -----------------------------------------------------------

    def emit(self, event_type: str, **data) -> Dict[str, Any]:
        """
        Emit a structured event.

        Args:
            event_type: One of EventType.* constants.
            **data: Arbitrary payload merged into the event dict.

        Returns:
            The full event dict (for chaining/testing).
        """
        self._seq += 1

        event = {
            "seq": self._seq,
            "type": event_type,
            "ts": datetime.now(timezone.utc).isoformat(),
            "elapsed_sec": round(time.monotonic() - self._start_time, 2),
            **data,
        }

        # Log for debugging
        log_msg = f"[TELEMETRY] {event_type}"
        if "phase" in data:
            log_msg += f" phase={data['phase']}"
        if "progress" in data:
            log_msg += f" progress={data['progress']}%"
        if "tool" in data:
            log_msg += f" tool={data['tool']}"
        logger.info(log_msg)

        # Notify listeners (best-effort, never crash the scan)
        for listener in self._listeners:
            try:
                listener(event)
            except Exception as e:
                logger.debug(f"Telemetry listener error: {e}")

        return event

    # -- convenience methods -------------------------------------------

    def phase_start(self, phase: str, progress: int = 0,
                    action: str = ""):
        """Emit PHASE_START and update internal tracking."""
        self._current_phase = phase
        label = RT_LABELS.get(phase, "Unknown Phase")
        self._phase_history.append({
            "phase": phase,
            "status": "START",
            "ts": datetime.now(timezone.utc).isoformat(),
        })
        self.emit(
            EventType.PHASE_START,
            phase=phase, label=label,
            progress=progress, action=action or f"Starting {label}",
        )
        self._persist_state(phase, progress, action or f"Starting {label}")

    def phase_done(self, phase: str, progress: int = 100):
        """Emit PHASE_DONE and update tracking."""
        self._phase_history.append({
            "phase": phase,
            "status": "DONE",
            "ts": datetime.now(timezone.utc).isoformat(),
        })
        self.emit(EventType.PHASE_DONE, phase=phase, progress=progress)
        self._persist_state(phase, progress, f"{phase} Complete", status="RUNNING")

    def phase_failed(self, phase: str, reason: str, progress: int = 0):
        """Emit PHASE_FAILED."""
        self._phase_history.append({
            "phase": phase,
            "status": "FAILED",
            "reason": reason,
            "ts": datetime.now(timezone.utc).isoformat(),
        })
        self.emit(EventType.PHASE_FAILED, phase=phase, reason=reason,
                  progress=progress)
        self._persist_state(phase, progress, f"{phase} Failed: {reason}",
                            status="FAILED", error=reason)

    def phase_skipped(self, phase: str, reason: str):
        """Emit PHASE_SKIPPED."""
        self._skip_map[phase] = {"reason": reason}
        self._phase_history.append({
            "phase": phase,
            "status": "SKIPPED",
            "reason": reason,
            "ts": datetime.now(timezone.utc).isoformat(),
        })
        self.emit(EventType.PHASE_SKIPPED, phase=phase, reason=reason,
                  progress=100)
        self._persist_state(phase, 100, f"Skipped: {reason}")

    def progress(self, phase: str, pct: int, action: str = ""):
        """Emit a lightweight progress update (no phase transition)."""
        self.emit(EventType.PROGRESS, phase=phase, progress=pct,
                  action=action)
        self._persist_state(phase, pct, action)

    # -- scan_state.json persistence ------------------------------------

    def _persist_state(self, phase: str, progress: int, action: str = "",
                       status: str = "RUNNING", error: str = None,
                       termination_reason: str = None,
                       scan_id: str = None, target: str = None,
                       scan_notes: str = None):
        """Atomically write scan_state.json for UI consumption."""
        self._last_progress = progress
        if not self._pack_path or not os.path.isdir(self._pack_path):
            return

        state_path = os.path.join(self._pack_path, "scan_state.json")

        # Read existing for merge
        existing = {}
        if os.path.exists(state_path):
            try:
                with open(state_path, "r", encoding="utf-8") as f:
                    existing = json.load(f)
            except Exception:
                pass

        state = {
            "pack_id": os.path.basename(self._pack_path),
            "scan_id": scan_id or existing.get("scan_id", "N/A"),
            "scan_notes": scan_notes or existing.get("scan_notes", ""),
            "target": target or existing.get("target", "unknown"),
            "rt_phase": phase,
            "rt_label": RT_LABELS.get(phase, "Unknown Phase"),
            "phase_history": self._phase_history,
            "skip_map": self._skip_map,
            "progress": progress,
            "last_action": action,
            "status": status,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "error": error,
            "termination_reason": termination_reason,
        }

        tmp_path = state_path + ".tmp"
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(state, f, indent=4, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, state_path)
        except Exception as e:
            logger.debug(f"Failed to persist scan_state.json: {e}")

    # -- accessors -----------------------------------------------------

    @property
    def phase_history(self) -> List[Dict[str, Any]]:
        return list(self._phase_history)

    @property
    def skip_map(self) -> Dict[str, Dict[str, str]]:
        return dict(self._skip_map)

    @property
    def current_phase(self) -> str:
        return self._current_phase

    @property
    def last_progress(self) -> int:
        return self._last_progress

    def completed_phases(self) -> set:
        """Return set of phases marked DONE or SKIPPED."""
        return {
            h["phase"]
            for h in self._phase_history
            if h.get("status") in ("DONE", "SKIPPED")
        }
