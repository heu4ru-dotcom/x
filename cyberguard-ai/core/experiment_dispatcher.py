"""
ExperimentDispatcher — Node selection and task assignment (Phase 12).

Assigns research experiments to the best-fit node based on:
  - Node load (capacity, available slots)
  - Resources (CPU, memory)
  - Specialization match (vuln class)
  - Capability match (features, technology expertise)

Scoring formula:
    node_score =
        (available_slots / max_concurrent) × 0.30   ← capacity
      + specialization_match               × 0.30   ← 1.0 if specialized, 0.3 if general
      + (1.0 - cpu_percent / 100)          × 0.20   ← CPU headroom
      + (1.0 - memory_percent / 100)       × 0.10   ← memory headroom
      + capability_bonus                   × 0.10   ← tech expertise / feature
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.node_health_registry import NodeHealthRegistry, NodeHealth
from core.node_capability_registry import NodeCapabilityRegistry

logger = logging.getLogger(__name__)


# ── Assignment Record ──────────────────────────────────────────────────

@dataclass
class AssignmentRecord:
    experiment_id: str
    hypothesis_id: str
    assigned_node: str
    score: float
    score_breakdown: Dict[str, float] = field(default_factory=dict)


# ── Dispatcher ─────────────────────────────────────────────────────────

class ExperimentDispatcher:
    """
    Assign experiments to the best-fit node.

    Usage:
        dispatcher = ExperimentDispatcher(health_registry, capability_registry)
        node_id = dispatcher.assign(experiment, hypothesis, nodes)
    """

    def __init__(
        self,
        health_registry: NodeHealthRegistry,
        capability_registry: NodeCapabilityRegistry = None,
    ):
        self._health = health_registry
        self._capabilities = capability_registry or NodeCapabilityRegistry()
        self._assignments: List[AssignmentRecord] = []
        self._total_dispatched = 0
        self._total_rejected = 0

    def assign(
        self,
        experiment: Any,
        hypothesis: Any = None,
        nodes: List[Any] = None,
    ) -> Optional[str]:
        """
        Select the best node for the given experiment.

        Returns node_id of the assigned node, or None if no eligible node.
        """
        vuln_class = ""
        technology = ""
        if hypothesis:
            vuln_class = getattr(hypothesis, "vuln_class", "")
            technology = getattr(hypothesis, "technology", "")

        # Get healthy nodes
        healthy_ids = self._health.get_healthy_nodes()
        if not healthy_ids:
            logger.warning("No healthy nodes available for dispatch")
            self._total_rejected += 1
            return None

        # Score each healthy node
        scored: List[tuple] = []
        for nid in healthy_ids:
            score, breakdown = self._score_node(nid, vuln_class, technology)
            if score > 0:
                scored.append((nid, score, breakdown))

        if not scored:
            logger.warning("No eligible nodes for experiment (vuln_class=%s)", vuln_class)
            self._total_rejected += 1
            return None

        # Sort descending by score
        scored.sort(key=lambda x: x[1], reverse=True)
        best_id, best_score, best_breakdown = scored[0]

        # Record assignment
        exp_id = getattr(experiment, "experiment_id", "unknown")
        hyp_id = getattr(hypothesis, "hypothesis_id", "") if hypothesis else ""
        self._assignments.append(AssignmentRecord(
            experiment_id=exp_id,
            hypothesis_id=hyp_id,
            assigned_node=best_id,
            score=best_score,
            score_breakdown=best_breakdown,
        ))
        self._total_dispatched += 1

        logger.info(
            "Dispatched experiment %s → node %s (score=%.3f)",
            exp_id, best_id, best_score,
        )
        return best_id

    def get_assignment_stats(self) -> Dict[str, Any]:
        node_counts: Dict[str, int] = {}
        for a in self._assignments:
            node_counts[a.assigned_node] = node_counts.get(a.assigned_node, 0) + 1

        return {
            "total_dispatched": self._total_dispatched,
            "total_rejected": self._total_rejected,
            "assignments_by_node": node_counts,
            "recent_assignments": [
                {
                    "experiment_id": a.experiment_id,
                    "node": a.assigned_node,
                    "score": round(a.score, 3),
                }
                for a in self._assignments[-10:]
            ],
        }

    # ── Scoring ────────────────────────────────────────────────────────

    def _score_node(self, node_id: str, vuln_class: str, technology: str) -> tuple:
        """Score a node for experiment assignment."""
        health = self._health.get_health(node_id)
        if not health or health.status not in ("healthy",):
            return 0.0, {}

        # Get runtime for capacity check
        runtime = self._health.get_runtime(node_id)
        if runtime:
            cap = runtime.get_capacity()
            max_slots = cap.max_concurrent_experiments
            available = cap.available_slots
            cpu = cap.cpu_percent
            mem = cap.memory_percent
        else:
            max_slots = 3
            available = max(0, max_slots - health.active_experiments)
            cpu = health.cpu_percent
            mem = health.memory_percent

        if available <= 0:
            return 0.0, {}

        # Capacity score
        capacity_score = available / max(max_slots, 1)

        # Specialization score
        spec_score = 0.3  # default for general node
        cap_entry = self._capabilities.get_capability(node_id)
        if cap_entry:
            if cap_entry.specializes_in(vuln_class):
                spec_score = 1.0
            elif cap_entry.supports_vuln_class(vuln_class):
                spec_score = 0.5

        # Resource scores
        cpu_score = max(0.0, 1.0 - cpu / 100.0)
        mem_score = max(0.0, 1.0 - mem / 100.0)

        # Capability bonus
        cap_bonus = 0.0
        if cap_entry and technology:
            if cap_entry.has_tech_expertise(technology):
                cap_bonus = 1.0

        # Composite
        score = (
            capacity_score * 0.30
            + spec_score * 0.30
            + cpu_score * 0.20
            + mem_score * 0.10
            + cap_bonus * 0.10
        )

        breakdown = {
            "capacity": round(capacity_score, 3),
            "specialization": round(spec_score, 3),
            "cpu_headroom": round(cpu_score, 3),
            "memory_headroom": round(mem_score, 3),
            "capability_bonus": round(cap_bonus, 3),
            "composite": round(score, 4),
        }

        return score, breakdown
