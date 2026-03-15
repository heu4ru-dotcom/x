"""
NodeHealthRegistry — Centralized node health tracking (Phase 12).

Monitors all cluster nodes, classifies health status, and determines
node eligibility for experiment dispatch.

Health states:
  healthy   → CPU < 80%, mem < 85%, heartbeat < 30s
  degraded  → CPU 80–95% or mem 85–95% or heartbeat 30–60s
  unhealthy → CPU > 95% or mem > 95% or heartbeat > 60s
  offline   → no heartbeat for > 120s
"""

import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


# ── Data Models ────────────────────────────────────────────────────────

@dataclass
class NodeHealth:
    """Health status for a single node."""
    node_id: str
    status: str = "healthy"  # healthy | degraded | unhealthy | offline
    cpu_percent: float = 0.0
    memory_percent: float = 0.0
    active_experiments: int = 0
    total_experiments_completed: int = 0
    last_heartbeat: str = ""
    uptime_seconds: float = 0.0
    specializations: List[str] = field(default_factory=list)
    error_count: int = 0
    last_error: str = ""

    def __post_init__(self):
        if not self.last_heartbeat:
            self.last_heartbeat = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "status": self.status,
            "cpu_percent": self.cpu_percent,
            "memory_percent": self.memory_percent,
            "active_experiments": self.active_experiments,
            "total_experiments_completed": self.total_experiments_completed,
            "last_heartbeat": self.last_heartbeat,
            "uptime_seconds": self.uptime_seconds,
            "specializations": self.specializations,
            "error_count": self.error_count,
        }


# ── Health Thresholds ──────────────────────────────────────────────────

DEFAULT_THRESHOLDS = {
    "cpu_degraded": 80.0,
    "cpu_unhealthy": 95.0,
    "mem_degraded": 85.0,
    "mem_unhealthy": 95.0,
    "heartbeat_degraded_sec": 30,
    "heartbeat_unhealthy_sec": 60,
    "heartbeat_offline_sec": 120,
}


# ── Registry ───────────────────────────────────────────────────────────

class NodeHealthRegistry:
    """
    Centralized health tracking for all cluster nodes.

    Usage:
        registry = NodeHealthRegistry()
        registry.register("node-1", node_runtime)
        registry.update_health("node-1", health_data)
        healthy = registry.get_healthy_nodes()
    """

    def __init__(self, config: Dict[str, Any] = None):
        cfg = (config or {}).get("distributed", {})
        self._thresholds = dict(DEFAULT_THRESHOLDS)
        if isinstance(cfg.get("health_thresholds"), dict):
            self._thresholds.update(cfg["health_thresholds"])

        self._heartbeat_interval = cfg.get("heartbeat_interval_seconds", 15)
        self._nodes: Dict[str, NodeHealth] = {}
        self._runtimes: Dict[str, Any] = {}  # node_id → AgentNodeRuntime

    def register(self, node_id: str, runtime: Any = None):
        """Register a node in the cluster."""
        self._nodes[node_id] = NodeHealth(node_id=node_id)
        if runtime:
            self._runtimes[node_id] = runtime
        logger.info("Node registered: %s", node_id)

    def deregister(self, node_id: str):
        """Remove a node from the cluster."""
        self._nodes.pop(node_id, None)
        self._runtimes.pop(node_id, None)
        logger.info("Node deregistered: %s", node_id)

    def update_health(self, node_id: str, health: NodeHealth):
        """Update health data for a node and reclassify status."""
        health.status = self._classify(health)
        self._nodes[node_id] = health

    def heartbeat(self, node_id: str, cpu: float = 0.0, memory: float = 0.0,
                  active_experiments: int = 0):
        """Process a heartbeat from a node."""
        if node_id not in self._nodes:
            self.register(node_id)

        health = self._nodes[node_id]
        health.cpu_percent = cpu
        health.memory_percent = memory
        health.active_experiments = active_experiments
        health.last_heartbeat = datetime.now(timezone.utc).isoformat()
        health.status = self._classify(health)

    def get_health(self, node_id: str) -> Optional[NodeHealth]:
        self._refresh_status(node_id)
        return self._nodes.get(node_id)

    def get_healthy_nodes(self) -> List[str]:
        """Return IDs of nodes eligible for experiment dispatch."""
        self._refresh_all()
        return [nid for nid, h in self._nodes.items() if h.status == "healthy"]

    def get_available_nodes(self) -> List[str]:
        """Return IDs of nodes that are healthy or degraded (existing work continues)."""
        self._refresh_all()
        return [nid for nid, h in self._nodes.items() if h.status in ("healthy", "degraded")]

    def get_all_health(self) -> Dict[str, NodeHealth]:
        self._refresh_all()
        return dict(self._nodes)

    def is_healthy(self, node_id: str) -> bool:
        self._refresh_status(node_id)
        h = self._nodes.get(node_id)
        return h is not None and h.status == "healthy"

    def get_runtime(self, node_id: str) -> Optional[Any]:
        return self._runtimes.get(node_id)

    def get_cluster_summary(self) -> Dict[str, Any]:
        self._refresh_all()
        status_counts = {"healthy": 0, "degraded": 0, "unhealthy": 0, "offline": 0}
        total_experiments = 0
        for h in self._nodes.values():
            status_counts[h.status] = status_counts.get(h.status, 0) + 1
            total_experiments += h.active_experiments

        return {
            "total_nodes": len(self._nodes),
            "status_counts": status_counts,
            "total_active_experiments": total_experiments,
            "healthy_node_ids": self.get_healthy_nodes(),
        }

    # ── Classification ─────────────────────────────────────────────────

    def _classify(self, health: NodeHealth) -> str:
        """Classify node health state based on thresholds."""
        t = self._thresholds

        # Check heartbeat staleness
        heartbeat_age = self._heartbeat_age_sec(health)
        if heartbeat_age > t["heartbeat_offline_sec"]:
            return "offline"
        if heartbeat_age > t["heartbeat_unhealthy_sec"]:
            return "unhealthy"

        # Check resources
        if health.cpu_percent > t["cpu_unhealthy"] or health.memory_percent > t["mem_unhealthy"]:
            return "unhealthy"
        if health.cpu_percent > t["cpu_degraded"] or health.memory_percent > t["mem_degraded"]:
            return "degraded"
        if heartbeat_age > t["heartbeat_degraded_sec"]:
            return "degraded"

        return "healthy"

    def _heartbeat_age_sec(self, health: NodeHealth) -> float:
        if not health.last_heartbeat:
            return float("inf")
        try:
            ts = datetime.fromisoformat(health.last_heartbeat)
            now = datetime.now(timezone.utc)
            return (now - ts).total_seconds()
        except (ValueError, TypeError):
            return float("inf")

    def _refresh_status(self, node_id: str):
        if node_id in self._nodes:
            self._nodes[node_id].status = self._classify(self._nodes[node_id])

    def _refresh_all(self):
        for node_id in list(self._nodes):
            self._refresh_status(node_id)
