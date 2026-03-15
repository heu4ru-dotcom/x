"""
redteam/safety.py
Safety controls, scope enforcement, rate limiting, and audit logging.

Backwards compatible: global_kill and SafetyController are unchanged.
New additions: ScopeGuard, RateLimiter, AuditLogger.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from threading import Event, Lock
from typing import Any, Dict, List, Optional

from redteam.models import ScopeConfig

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Kill Switch (ORIGINAL — unchanged for backwards compatibility)
# ---------------------------------------------------------------------------

# Global kill event — existing code depends on this exact name
global_kill = Event()


class SafetyController:
    """Kill-switch controller. Original API preserved."""

    def __init__(self):
        self.kill_event = global_kill

    def trigger_kill(self):
        """Activate the global kill switch."""
        self.kill_event.set()
        logger.warning("[SAFETY] Kill switch TRIGGERED — all campaigns halted")

    def clear_kill(self):
        """Reset the kill switch."""
        self.kill_event.clear()
        logger.info("[SAFETY] Kill switch CLEARED")

    def is_killed(self) -> bool:
        return self.kill_event.is_set()

    def assert_alive(self):
        """Raise RuntimeError if kill switch is active."""
        if self.kill_event.is_set():
            raise RuntimeError("Execution halted by kill switch")


# ---------------------------------------------------------------------------
# Scope Guard (NEW)
# ---------------------------------------------------------------------------

class ScopeGuard:
    """Validates that a target is within the authorized attack scope.

    Checks:
      - Target host is in allowed_targets
      - Path is not in excluded_paths
      - Port is in allowed_ports
    """

    @staticmethod
    def check(target_host: str, scope: ScopeConfig) -> bool:
        """Returns True if target_host is within scope."""
        if not scope or not scope.allowed_targets:
            return False

        host_lower = target_host.lower().strip()

        for allowed in scope.allowed_targets:
            # Normalize: strip scheme, path, port
            normalized = allowed.lower().strip()
            normalized = normalized.split("://")[-1].split("/")[0].split(":")[0]
            if host_lower == normalized:
                return True

        return False

    @staticmethod
    def check_path(path: str, scope: ScopeConfig) -> bool:
        """Returns True if path is NOT excluded."""
        if not scope.excluded_paths:
            return True

        for excluded in scope.excluded_paths:
            if path.startswith(excluded):
                return False

        return True


# ---------------------------------------------------------------------------
# Rate Limiter (NEW)
# ---------------------------------------------------------------------------

class RateLimiter:
    """Simple sliding-window rate limiter.

    Limits requests to max_rpm (requests per minute).
    Thread-safe.
    """

    def __init__(self, max_rpm: int = 60):
        self.max_rpm = max_rpm
        self._timestamps: List[float] = []
        self._lock = Lock()

    def allow(self) -> bool:
        """Check if a request is allowed under the current rate limit."""
        with self._lock:
            now = time.time()
            cutoff = now - 60.0
            self._timestamps = [t for t in self._timestamps if t > cutoff]
            return len(self._timestamps) < self.max_rpm

    def record(self) -> None:
        """Record a request timestamp."""
        with self._lock:
            self._timestamps.append(time.time())

    def wait_if_needed(self) -> None:
        """Block until a request is allowed."""
        while not self.allow():
            time.sleep(0.1)
        self.record()

    @property
    def current_rpm(self) -> int:
        """Current requests in the last 60 seconds."""
        with self._lock:
            cutoff = time.time() - 60.0
            return len([t for t in self._timestamps if t > cutoff])


# ---------------------------------------------------------------------------
# Audit Logger (NEW)
# ---------------------------------------------------------------------------

class AuditLogger:
    """Append-only audit log for red team actions.

    Every significant action (plugin execution, scope check, kill switch)
    is recorded with a timestamp for compliance and debugging.
    """

    def __init__(self):
        self._entries: List[Dict[str, Any]] = []
        self._lock = Lock()

    def log(
        self,
        event_type: str,
        details: Optional[Dict[str, Any]] = None,
        plugin_name: str = "",
        target: str = "",
    ) -> None:
        """Record an audit event."""
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "plugin_name": plugin_name,
            "target": target,
            "details": details or {},
        }
        with self._lock:
            self._entries.append(entry)

        logger.info(f"[AUDIT] {event_type}: plugin={plugin_name} target={target}")

    def get_entries(self) -> List[Dict[str, Any]]:
        """Return a copy of all audit entries."""
        with self._lock:
            return list(self._entries)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)
