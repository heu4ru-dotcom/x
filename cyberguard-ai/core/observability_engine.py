"""
ObservabilityEngine — Structured logging, metrics, and tracing for CyberGuard-AI.

Provides JSON-formatted logs and tracks scan performance metrics
to enable operational monitoring in production environments.
"""

import json
import logging
import time
from datetime import datetime, timezone
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class ObservabilityEngine:
    """
    Manages structured logging and telemetric data.
    """

    def __init__(self, ctx: Any):
        self._ctx = ctx
        self._metrics = {
            "phases": {},
            "tools": [],
            "start_time": time.time(),
            "total_duration": 0
        }

    def log_event(self, level: str, event_type: str, message: str, **kwargs):
        """Log a structured JSON event."""
        log_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "scan_id": self._ctx.scan_id,
            "target": self._ctx.target,
            "level": level.upper(),
            "event_type": event_type,
            "message": message,
            **kwargs
        }
        
        # In a real environment, we'd print this or send to a collector
        # Here we use the standard logger but format the message as JSON
        log_msg = json.dumps(log_data)
        if level.lower() == "info":
            logger.info(log_msg)
        elif level.lower() == "error":
            logger.error(log_msg)
        else:
            logger.debug(log_msg)

    def start_phase(self, phase_name: str):
        self._metrics["phases"][phase_name] = {"start": time.time()}

    def end_phase(self, phase_name: str, status: str = "done"):
        if phase_name in self._metrics["phases"]:
            self._metrics["phases"][phase_name]["end"] = time.time()
            self._metrics["phases"][phase_name]["duration"] = (
                self._metrics["phases"][phase_name]["end"] - self._metrics["phases"][phase_name]["start"]
            )
            self._metrics["phases"][phase_name]["status"] = status

    def record_tool_metric(self, tool_name: str, duration: float, exit_code: int):
        self._metrics["tools"].append({
            "name": tool_name,
            "duration": duration,
            "exit_code": exit_code,
            "timestamp": datetime.now(timezone.utc).isoformat()
        })

    def get_metrics_summary(self) -> Dict[str, Any]:
        self._metrics["total_duration"] = time.time() - self._metrics["start_time"]
        return {
            "scan_id": self._ctx.scan_id,
            "total_duration_sec": round(self._metrics["total_duration"], 2),
            "phases": self._metrics["phases"],
            "tool_summary": {
                "count": len(self._metrics["tools"]),
                "avg_duration": sum(t["duration"] for t in self._metrics["tools"]) / len(self._metrics["tools"]) if self._metrics["tools"] else 0
            }
        }
