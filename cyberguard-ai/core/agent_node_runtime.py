"""
AgentNodeRuntime — Worker node runtime encapsulation (Phase 12).

Each worker node runs its own ScanEngine, AttackEngine, ExperimentRunner,
and PayloadGenerator. Receives experiment assignments from the
ResearchCoordinator and reports results back.

Operates independently but synchronizes findings via GlobalResearchMemory.
"""

import asyncio
import logging
import time
import uuid
import psutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from core.node_health_registry import NodeHealth

logger = logging.getLogger(__name__)


# ── Node Capacity ──────────────────────────────────────────────────────

@dataclass
class NodeCapacity:
    """Current capacity snapshot of a node."""
    max_concurrent_experiments: int = 3
    active_experiments: int = 0
    available_slots: int = 3
    cpu_percent: float = 0.0
    memory_percent: float = 0.0


# ── AgentNodeRuntime ───────────────────────────────────────────────────

class AgentNodeRuntime:
    """
    Encapsulates a worker node's runtime.

    Usage (standalone):
        node = AgentNodeRuntime("node-001")
        await node.start()
        result = await node.execute_experiment(experiment)
        await node.stop()

    Usage (coordinated):
        Registered with ResearchCoordinator, receives experiments via dispatch.
    """

    def __init__(
        self,
        node_id: str = "",
        config: Dict[str, Any] = None,
        ctx: Any = None,
    ):
        self._node_id = node_id or f"node-{uuid.uuid4().hex[:6]}"
        self._config = config or {}
        self._ctx = ctx
        self._started = False
        self._start_time: Optional[float] = None

        # Subsystems (lazily resolved)
        self._experiment_runner = None
        self._payload_generator = None
        self._research_memory = None
        self._budget_controller = None

        # Runtime state
        self._active_experiments: Dict[str, Any] = {}
        self._max_concurrent = self._config.get("max_concurrent_experiments", 3)
        self._total_completed = 0
        self._total_findings = 0
        self._specializations: List[str] = self._config.get("specializations", [])

    @property
    def node_id(self) -> str:
        return self._node_id

    @property
    def specializations(self) -> List[str]:
        return list(self._specializations)

    async def start(self):
        """Initialize node subsystems."""
        if self._started:
            return

        # Resolve subsystems from context if available
        if self._ctx:
            from core.payload_generator import PayloadGenerator
            from core.research_memory import ResearchMemory
            from core.research_budget_controller import ResearchBudgetController
            from core.experiment_runner import ExperimentRunner

            self._research_memory = getattr(self._ctx, "_research_memory", None) or ResearchMemory()
            self._budget_controller = getattr(self._ctx, "research_budget", None) or ResearchBudgetController(self._ctx, {})
            self._payload_generator = PayloadGenerator(research_memory=self._research_memory)
            self._experiment_runner = ExperimentRunner(
                self._ctx, self._payload_generator,
                self._research_memory, self._budget_controller,
            )

        self._start_time = time.monotonic()
        self._started = True
        logger.info("AgentNodeRuntime %s started", self._node_id)

    async def stop(self):
        """Graceful shutdown — wait for active experiments."""
        if not self._started:
            return

        # Wait for active experiments (with timeout)
        timeout = 30
        start = time.monotonic()
        while self._active_experiments and (time.monotonic() - start) < timeout:
            await asyncio.sleep(0.5)

        self._started = False
        logger.info(
            "AgentNodeRuntime %s stopped (completed=%d, findings=%d)",
            self._node_id, self._total_completed, self._total_findings,
        )

    async def execute_experiment(self, experiment: Any) -> Any:
        """Execute a single experiment on this node."""
        if not self._started:
            raise RuntimeError(f"Node {self._node_id} not started")

        if not self._experiment_runner:
            raise RuntimeError(f"Node {self._node_id}: ExperimentRunner not initialized")

        exp_id = getattr(experiment, "experiment_id", "unknown")
        self._active_experiments[exp_id] = experiment

        try:
            result = await self._experiment_runner.execute(experiment)
            result = self._experiment_runner.validate_result(result)
            self._total_completed += 1
            self._total_findings += len(getattr(result, "findings", []))
            return result

        except Exception as e:
            logger.error("Node %s: experiment %s failed: %s", self._node_id, exp_id, e)
            raise

        finally:
            self._active_experiments.pop(exp_id, None)

    def get_active_experiments(self) -> List[str]:
        return list(self._active_experiments.keys())

    def get_capacity(self) -> NodeCapacity:
        """Get current capacity snapshot."""
        active = len(self._active_experiments)
        try:
            cpu = psutil.cpu_percent(interval=0)
            mem = psutil.virtual_memory().percent
        except Exception:
            cpu = 0.0
            mem = 0.0

        return NodeCapacity(
            max_concurrent_experiments=self._max_concurrent,
            active_experiments=active,
            available_slots=max(0, self._max_concurrent - active),
            cpu_percent=cpu,
            memory_percent=mem,
        )

    def get_health(self) -> NodeHealth:
        """Get current health status."""
        cap = self.get_capacity()
        uptime = time.monotonic() - self._start_time if self._start_time else 0.0

        return NodeHealth(
            node_id=self._node_id,
            cpu_percent=cap.cpu_percent,
            memory_percent=cap.memory_percent,
            active_experiments=cap.active_experiments,
            total_experiments_completed=self._total_completed,
            uptime_seconds=round(uptime, 1),
            specializations=list(self._specializations),
        )

    def is_healthy(self) -> bool:
        health = self.get_health()
        return health.cpu_percent < 95 and health.memory_percent < 95

    def has_capacity(self) -> bool:
        return len(self._active_experiments) < self._max_concurrent

    def get_stats(self) -> Dict[str, Any]:
        return {
            "node_id": self._node_id,
            "started": self._started,
            "total_completed": self._total_completed,
            "total_findings": self._total_findings,
            "active_experiments": len(self._active_experiments),
            "specializations": self._specializations,
        }
