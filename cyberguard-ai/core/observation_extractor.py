"""
ObservationExtractor — Structured signal extraction from AttackSurfaceGraph.

Phase 11 Rev 3: Separates graph storage from signal extraction and
hypothesis reasoning.

Data flow:
    AttackSurfaceGraph → ObservationExtractor → ObservationSet → HypothesisEngine

Features:
  - Typed node extraction by NodeType
  - Structural graph pattern detection (clusters, chains, isolated nodes)
  - Per-node exposure scoring based on connectivity and reachability
  - Read-only — never mutates the graph
"""

import logging
import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)


# ── Exposure Score ─────────────────────────────────────────────────────

@dataclass
class ExposureScore:
    """Per-node exposure metric."""
    node_id: str
    score: float  # 0.0 – 1.0
    edge_count: int = 0
    is_external: bool = False
    has_parameters: bool = False


# ── Graph Pattern ──────────────────────────────────────────────────────

@dataclass
class GraphPattern:
    """A detected structural pattern in the graph."""
    pattern_type: str  # "multi_param_endpoint", "ssrf_chain", "isolated_service", "auth_bypass_candidate"
    node_ids: List[str] = field(default_factory=list)
    confidence: float = 0.5
    description: str = ""


# ── ObservationSet (extended) ──────────────────────────────────────────

@dataclass
class ObservationSet:
    """Structured signals extracted from AttackSurfaceGraph."""
    technologies: List[Any] = field(default_factory=list)
    endpoints: List[Any] = field(default_factory=list)
    parameters: List[Any] = field(default_factory=list)
    existing_vulns: List[Any] = field(default_factory=list)
    services: List[Any] = field(default_factory=list)
    graph_patterns: List[GraphPattern] = field(default_factory=list)
    exposure_scores: Dict[str, float] = field(default_factory=dict)


# ── Extractor ──────────────────────────────────────────────────────────

class ObservationExtractor:
    """
    Read-only extraction of structured signals from AttackSurfaceGraph.

    Usage:
        extractor = ObservationExtractor(ctx.attack_graph)
        observations = extractor.extract()
    """

    def __init__(self, graph: Any):
        self._graph = graph

    def extract(self, current_graph: Optional[Any] = None) -> ObservationSet:
        """Extract all structured signals from the graph."""
        graph_to_use = current_graph or self._graph
        if not graph_to_use:
            logger.warning("No AttackSurfaceGraph available for extraction.")
            return ObservationSet()

        # Update self._graph if a new one was provided for subsequent helper calls
        if current_graph:
            self._graph = current_graph

        try:
            from core.graph_entities import NodeType
        except ImportError:
            logger.error("graph_entities not available — cannot extract observations.")
            return ObservationSet()

        obs = ObservationSet(
            technologies=self._nodes_by_type(NodeType.TECHNOLOGY),
            endpoints=self._nodes_by_type(NodeType.ENDPOINT),
            parameters=self._nodes_by_type(NodeType.PARAMETER),
            existing_vulns=self._nodes_by_type(NodeType.VULNERABILITY),
            services=self._nodes_by_type(NodeType.SERVICE),
        )

        # Compute derived signals
        obs.exposure_scores = self._compute_exposure_scores(obs)
        obs.graph_patterns = self._detect_patterns(obs)

        logger.info(
            "Extracted observations: %d endpoints, %d params, %d techs, %d vulns, %d services, %d patterns",
            len(obs.endpoints), len(obs.parameters), len(obs.technologies),
            len(obs.existing_vulns), len(obs.services), len(obs.graph_patterns),
        )
        return obs

    def extract_by_type(self, node_type: Any) -> List[Any]:
        """Extract nodes of a specific type."""
        return self._nodes_by_type(node_type)

    # ── Exposure Scoring ───────────────────────────────────────────────

    def compute_exposure_scores(self) -> Dict[str, float]:
        """Public interface for per-node exposure scoring."""
        obs = self.extract()
        return obs.exposure_scores

    def _compute_exposure_scores(self, obs: ObservationSet) -> Dict[str, float]:
        """
        Per-node exposure score based on:
          - Edge count (connectivity)
          - Parameter count (attack surface width)
          - External reachability
        """
        scores: Dict[str, float] = {}
        repo = getattr(self._graph, "repo", None)
        if not repo:
            return scores

        all_nodes = (
            obs.endpoints + obs.parameters + obs.technologies
            + obs.services + obs.existing_vulns
        )
        if not all_nodes:
            return scores

        max_edges = 1
        for node in all_nodes:
            nid = getattr(node, "node_id", "")
            if not nid:
                continue
            edges = self._count_edges(nid)
            max_edges = max(max_edges, edges)

        for node in all_nodes:
            nid = getattr(node, "node_id", "")
            if not nid:
                continue
            edges = self._count_edges(nid)
            edge_score = edges / max_edges

            has_params = any(
                getattr(p, "endpoint_id", "") == nid
                for p in obs.parameters
            )
            param_bonus = 0.2 if has_params else 0.0

            is_endpoint = node in obs.endpoints
            endpoint_bonus = 0.15 if is_endpoint else 0.0

            score = min(1.0, edge_score * 0.6 + param_bonus + endpoint_bonus + 0.05)
            scores[nid] = round(score, 3)

        return scores

    # ── Pattern Detection ──────────────────────────────────────────────

    def detect_patterns(self) -> List[GraphPattern]:
        """Public interface for pattern detection."""
        obs = self.extract()
        return obs.graph_patterns

    def _detect_patterns(self, obs: ObservationSet) -> List[GraphPattern]:
        """Detect structural graph patterns."""
        patterns: List[GraphPattern] = []

        # 1. Multi-parameter endpoints (high attack surface)
        patterns.extend(self._detect_multi_param_endpoints(obs))

        # 2. SSRF chains (vulnerability → internal service)
        patterns.extend(self._detect_ssrf_chains(obs))

        # 3. Isolated services (no edges to endpoints)
        patterns.extend(self._detect_isolated_services(obs))

        return patterns

    def _detect_multi_param_endpoints(self, obs: ObservationSet) -> List[GraphPattern]:
        """Endpoints with ≥3 parameters — broad attack surface."""
        patterns = []
        param_counts: Dict[str, List[str]] = {}
        for p in obs.parameters:
            ep_id = getattr(p, "endpoint_id", "")
            p_id = getattr(p, "node_id", "")
            if ep_id:
                param_counts.setdefault(ep_id, []).append(p_id)

        for ep_id, param_ids in param_counts.items():
            if len(param_ids) >= 3:
                patterns.append(GraphPattern(
                    pattern_type="multi_param_endpoint",
                    node_ids=[ep_id] + param_ids,
                    confidence=0.7,
                    description=f"Endpoint {ep_id} has {len(param_ids)} parameters — broad attack surface",
                ))
        return patterns

    def _detect_ssrf_chains(self, obs: ObservationSet) -> List[GraphPattern]:
        """SSRF vulnerability + internal service → chain exploitation candidate."""
        patterns = []
        ssrf_vulns = [
            v for v in obs.existing_vulns
            if "ssrf" in getattr(v, "vuln_type", "").lower()
        ]
        internal_services = [
            s for s in obs.services
            if any(kw in getattr(s, "service_name", "").lower()
                   for kw in ("localhost", "127.0.0.1", "internal", "10.", "172.16", "192.168"))
        ]
        if ssrf_vulns and internal_services:
            patterns.append(GraphPattern(
                pattern_type="ssrf_chain",
                node_ids=[getattr(v, "node_id", "") for v in ssrf_vulns]
                         + [getattr(s, "node_id", "") for s in internal_services],
                confidence=0.8,
                description="SSRF confirmed + internal services detected — chain exploitation possible",
            ))
        return patterns

    def _detect_isolated_services(self, obs: ObservationSet) -> List[GraphPattern]:
        """Services with no connected endpoints — may indicate hidden attack surface."""
        patterns = []
        endpoint_ids = {getattr(ep, "node_id", "") for ep in obs.endpoints}
        for svc in obs.services:
            svc_id = getattr(svc, "node_id", "")
            edges = self._count_edges(svc_id)
            if edges == 0 and svc_id not in endpoint_ids:
                patterns.append(GraphPattern(
                    pattern_type="isolated_service",
                    node_ids=[svc_id],
                    confidence=0.4,
                    description=f"Service {svc_id} has no edges — potential hidden surface",
                ))
        return patterns

    # ── Helpers ────────────────────────────────────────────────────────

    def _nodes_by_type(self, node_type: Any) -> List[Any]:
        repo = getattr(self._graph, "repo", None)
        if not repo or not hasattr(repo, "get_nodes_by_type"):
            return []
        try:
            return repo.get_nodes_by_type(node_type)
        except Exception:
            return []

    def _count_edges(self, node_id: str) -> int:
        repo = getattr(self._graph, "repo", None)
        if not repo:
            return 0
        try:
            if hasattr(repo, "get_edges_for_node"):
                return len(repo.get_edges_for_node(node_id))
            return 0
        except Exception:
            return 0
