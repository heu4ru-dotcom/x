"""
ResearchCoordinator — Central distributed research orchestrator (Phase 12).

Manages the full distributed research lifecycle:
  - Accepts hypotheses from HypothesisEngine
  - Dispatches experiments to worker nodes via ExperimentDispatcher
  - Tracks active research tasks across the cluster
  - Enforces global research budgets
  - Prevents duplicate experiments via GlobalResearchMemory hash registry
  - Aggregates results and feeds back to LearningEngine

In single-node mode, operates in-process with a single AgentNodeRuntime.
"""

import asyncio
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from core.node_health_registry import NodeHealthRegistry
from core.node_capability_registry import NodeCapabilityRegistry
from core.experiment_dispatcher import ExperimentDispatcher
from core.global_research_memory import GlobalResearchMemory
from core.research_memory import ResearchHypothesis, HypothesisStatus

logger = logging.getLogger(__name__)


# ── Coordinator Config ─────────────────────────────────────────────────

DEFAULT_COORDINATOR_CONFIG = {
    "global_budget": 1000,              # max requests across cluster
    "max_experiments_per_cycle": 200,    # total experiments per cluster cycle
    "max_nodes": 10,
    "heartbeat_interval_seconds": 15,
    "result_collection_timeout_sec": 60,
}


# ── Cluster Research Report ────────────────────────────────────────────

@dataclass
class ClusterResearchReport:
    """Summary of a distributed research cycle."""
    cluster_run_id: str = ""
    total_hypotheses_submitted: int = 0
    total_experiments_dispatched: int = 0
    total_experiments_completed: int = 0
    total_findings: int = 0
    total_strategies_learned: int = 0
    duplicates_prevented: int = 0
    budget_consumed: int = 0
    nodes_used: List[str] = field(default_factory=list)
    duration_seconds: float = 0.0
    findings: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cluster_run_id": self.cluster_run_id,
            "total_hypotheses_submitted": self.total_hypotheses_submitted,
            "total_experiments_dispatched": self.total_experiments_dispatched,
            "total_experiments_completed": self.total_experiments_completed,
            "total_findings": self.total_findings,
            "total_strategies_learned": self.total_strategies_learned,
            "duplicates_prevented": self.duplicates_prevented,
            "budget_consumed": self.budget_consumed,
            "nodes_used": self.nodes_used,
            "duration_seconds": self.duration_seconds,
            "findings": self.findings,
        }


# ── ResearchCoordinator ───────────────────────────────────────────────

class ResearchCoordinator:
    """
    Central orchestrator for distributed research.

    Usage (single-node, in-process):
        coordinator = ResearchCoordinator(config)
        coordinator.register_node(node_runtime)
        await coordinator.start()
        report = await coordinator.submit_hypotheses(hypotheses)
        await coordinator.stop()

    Usage (multi-node):
        coordinator = ResearchCoordinator(config, mode="coordinator")
        coordinator.register_node(remote_node_1)
        coordinator.register_node(remote_node_2)
        await coordinator.start()
        ...
    """

    def __init__(self, config: Dict[str, Any] = None, mode: str = "single"):
        cfg = config or {}
        dist_cfg = cfg.get("distributed", cfg)

        self._config = {**DEFAULT_COORDINATOR_CONFIG, **dist_cfg}
        self._mode = mode  # "single" | "coordinator" | "worker"
        self._cluster_run_id = f"cluster-{uuid.uuid4().hex[:8]}"
        self._started = False

        # Subsystems
        self._health_registry = NodeHealthRegistry(cfg)
        self._capability_registry = NodeCapabilityRegistry()
        self._dispatcher = ExperimentDispatcher(self._health_registry, self._capability_registry)
        self._global_memory = GlobalResearchMemory()

        # Budget tracking
        self._global_budget_limit = self._config.get("global_budget", 1000)
        self._global_budget_consumed = 0
        self._max_experiments = self._config.get("max_experiments_per_cycle", 200)
        self._experiments_dispatched = 0

        # Active experiment tracking
        self._active_tasks: Dict[str, Dict[str, Any]] = {}  # experiment_id → metadata
        self._completed_results: List[Any] = []

    async def start(self):
        """Start the coordinator."""
        if self._started:
            return
        self._started = True
        logger.info("ResearchCoordinator started (mode=%s, run=%s)", self._mode, self._cluster_run_id)

    async def stop(self):
        """Graceful shutdown."""
        if not self._started:
            return
        # Save global memory
        self._global_memory.save()
        self._global_memory.create_cluster_snapshot(self._cluster_run_id)
        self._started = False
        logger.info("ResearchCoordinator stopped")

    # ── Node Management ────────────────────────────────────────────────

    def register_node(self, node: Any, capability_profile: str = "general"):
        """Register a worker node."""
        nid = getattr(node, "node_id", str(id(node)))
        self._health_registry.register(nid, node)
        self._capability_registry.register_from_profile(nid, capability_profile)

        # Initial heartbeat
        self._health_registry.heartbeat(nid)
        logger.info("Registered node %s (profile=%s)", nid, capability_profile)

    def deregister_node(self, node_id: str):
        """Remove a node from the cluster."""
        self._health_registry.deregister(node_id)
        self._capability_registry.deregister(node_id)

    def get_active_nodes(self) -> List[Dict[str, Any]]:
        health_map = self._health_registry.get_all_health()
        return [h.to_dict() for h in health_map.values()]

    # ── Experiment Management ──────────────────────────────────────────

    async def submit_hypotheses(
        self,
        hypotheses: List[ResearchHypothesis],
        experiment_designer: Any = None,
    ) -> ClusterResearchReport:
        """
        Accept hypotheses and dispatch experiments across the cluster.

        Args:
            hypotheses: Validated hypotheses to test
            experiment_designer: ExperimentRunner used to design experiments

        Returns:
            ClusterResearchReport summarizing the cycle
        """
        import time
        start = time.monotonic()
        report = ClusterResearchReport(cluster_run_id=self._cluster_run_id)
        report.total_hypotheses_submitted = len(hypotheses)

        for hypothesis in hypotheses:
            # Budget check
            if self.is_budget_exhausted():
                logger.warning("Global budget exhausted — stopping dispatch")
                break

            if self._experiments_dispatched >= self._max_experiments:
                logger.warning("Max experiments per cycle reached")
                break

            # Cluster-wide dedup
            if self._global_memory.is_hash_known(hypothesis.fingerprint):
                existing = self._global_memory.get_hash_status(hypothesis.fingerprint)
                status = existing.get("status", "") if existing else ""
                if status in (HypothesisStatus.CONFIRMED.value, HypothesisStatus.REFUTED.value, HypothesisStatus.TESTING.value):
                    report.duplicates_prevented += 1
                    continue

            # Design experiment
            experiment = None
            if experiment_designer:
                try:
                    experiment = await experiment_designer.design_experiment(hypothesis)
                except Exception as e:
                    logger.warning("Experiment design failed for %s: %s", hypothesis.hypothesis_id, e)
                    continue
            else:
                # Create a lightweight experiment stub
                experiment = self._create_stub_experiment(hypothesis)

            if not experiment:
                continue

            # Dispatch to best node
            node_id = self._dispatcher.assign(experiment, hypothesis)
            if not node_id:
                continue  # No eligible node — skip

            # Register in global memory
            self._global_memory.register_hypothesis_hash(
                hypothesis.fingerprint, node_id, HypothesisStatus.TESTING.value
            )

            # Execute on node
            runtime = self._health_registry.get_runtime(node_id)
            if not runtime:
                continue

            try:
                result = await runtime.execute_experiment(experiment)
                self._experiments_dispatched += 1
                report.total_experiments_dispatched += 1
                report.total_experiments_completed += 1

                # Process findings
                findings = getattr(result, "findings", [])
                report.total_findings += len(findings)
                report.findings.extend(findings)
                budget = getattr(result, "budget_consumed", 0)
                report.budget_consumed += budget
                self._global_budget_consumed += budget

                # Update global memory
                result_dict = {
                    "experiment_id": getattr(result, "experiment_id", ""),
                    "hypothesis_id": hypothesis.hypothesis_id,
                    "findings": findings,
                    "payloads_sent": getattr(result, "payloads_sent", 0),
                    "budget_consumed": budget,
                }
                self._global_memory.merge_node_results(node_id, [result_dict])

                # Update hash status
                final_status = HypothesisStatus.CONFIRMED.value if findings else HypothesisStatus.REFUTED.value
                self._global_memory.register_hypothesis_hash(
                    hypothesis.fingerprint, node_id, final_status,
                )

                # Track strategy
                learned = getattr(result, "learned_strategy", None)
                if learned:
                    from dataclasses import asdict
                    self._global_memory.merge_node_strategies(node_id, [asdict(learned)])
                    report.total_strategies_learned += 1

                if node_id not in report.nodes_used:
                    report.nodes_used.append(node_id)

            except Exception as e:
                logger.error("Experiment execution failed on %s: %s", node_id, e)
                self._global_memory.register_hypothesis_hash(
                    hypothesis.fingerprint, node_id, HypothesisStatus.REFUTED.value,
                )

        report.duration_seconds = time.monotonic() - start
        self._global_memory.save()

        logger.info(
            "Cluster cycle complete: %d dispatched, %d completed, %d findings, %d duplicates prevented",
            report.total_experiments_dispatched, report.total_experiments_completed,
            report.total_findings, report.duplicates_prevented,
        )
        return report

    async def get_experiment_status(self, experiment_id: str) -> Dict:
        """Get status of a specific experiment."""
        if experiment_id in self._active_tasks:
            return self._active_tasks[experiment_id]
        return {"status": "unknown", "experiment_id": experiment_id}

    async def cancel_experiment(self, experiment_id: str):
        """Cancel a running experiment."""
        self._active_tasks.pop(experiment_id, None)

    # ── Budget ─────────────────────────────────────────────────────────

    def get_global_budget(self) -> Dict[str, Any]:
        return {
            "limit": self._global_budget_limit,
            "consumed": self._global_budget_consumed,
            "remaining": self._global_budget_limit - self._global_budget_consumed,
            "utilization_pct": round(
                (self._global_budget_consumed / max(self._global_budget_limit, 1)) * 100, 1
            ),
        }

    def is_budget_exhausted(self) -> bool:
        return self._global_budget_consumed >= self._global_budget_limit

    # ── Deduplication ──────────────────────────────────────────────────

    def is_experiment_in_progress(self, hypothesis_hash: str) -> bool:
        entry = self._global_memory.get_hash_status(hypothesis_hash)
        if not entry:
            return False
        return entry.get("status") == HypothesisStatus.TESTING.value

    # ── Results ────────────────────────────────────────────────────────

    async def collect_results(self) -> List[Any]:
        return list(self._completed_results)

    def get_cluster_summary(self) -> Dict[str, Any]:
        return {
            "cluster_run_id": self._cluster_run_id,
            "mode": self._mode,
            "started": self._started,
            "budget": self.get_global_budget(),
            "experiments_dispatched": self._experiments_dispatched,
            "node_summary": self._health_registry.get_cluster_summary(),
            "dispatch_stats": self._dispatcher.get_assignment_stats(),
            "global_memory_stats": self._global_memory.get_cluster_stats(),
        }

    # ── Internal ───────────────────────────────────────────────────────

    def _create_stub_experiment(self, hypothesis: ResearchHypothesis) -> Any:
        """Create a stub experiment when no ExperimentRunner is available."""
        try:
            from core.experiment_runner import SecurityExperiment
            return SecurityExperiment(
                experiment_id=f"exp-{uuid.uuid4().hex[:8]}",
                hypothesis_id=hypothesis.hypothesis_id,
                target_url="",
                payloads=[],
                max_requests=hypothesis.required_payloads,
            )
        except ImportError:
            return None
