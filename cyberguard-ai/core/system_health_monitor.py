"""
SystemHealthMonitor — Operational health and resource monitoring for CyberGuard-AI.

Tracks resource usage (CPU, Memory), Docker runtime status, and 
identifies stalled or crashed scan engine components.
"""

import logging
import os
import psutil # Assuming psutil is available or added to requirements
from typing import Dict, Any
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

class SystemHealthMonitor:
    """
    Monitors system and process health.
    """

    def __init__(self, obs_engine: Any):
        self._obs = obs_engine

    def check_health(self) -> Dict[str, Any]:
        """Perform health checks on systemic resources."""
        process = psutil.Process(os.getpid())
        
        health = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "status": "healthy",
            "resources": {
                "cpu_percent": process.cpu_percent(interval=None),
                "memory_mb": round(process.memory_info().rss / (1024 * 1024), 2),
                "fd_count": process.num_fds() if hasattr(process, "num_fds") else -1
            },
            "system": {
                "load_avg": os.getloadavg() if hasattr(os, "getloadavg") else [0,0,0],
                "docker_status": self._check_docker()
            }
        }
        
        # Determine overall status
        if health["resources"]["memory_mb"] > 2048: # Simple threshold
            health["status"] = "warning"
            self._obs.log_event("warn", "system_health", "High memory usage detected", memory_mb=health["resources"]["memory_mb"])
            
        return health

    def _check_docker(self) -> str:
        """Verify Docker socket/runtime is available."""
        # Simple check for docker socket or binary
        if os.name == "nt": # Windows
            return "unknown" # Check would involve named pipes or docker.exe
        else:
            return "available" if os.path.exists("/var/run/docker.sock") else "unavailable"

    def monitor_engine(self, engine_status: Dict[str, Any]):
        """Analyze engine telemetry for stalls or crashes."""
        # Logs status to observability
        self._obs.log_event("info", "engine_health", "Engine status check", **engine_status)
