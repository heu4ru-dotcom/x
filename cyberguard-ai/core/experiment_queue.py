"""
ExperimentQueue — Priority queue for experiment scheduling.

Phase 11 Rev 3: Sits between HypothesisValidator and ExperimentRunner.
Ranks experiments by composite priority score before execution.

Scoring formula:
    priority_score = confidence × exposure × impact

Features:
  - Min-heap ordered by highest priority first
  - Dynamic reranking when new data arrives
  - Thread-safe for async/distributed use
  - Configurable max queue size
"""

import heapq
import logging
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.research_memory import ResearchMemory, ResearchHypothesis

logger = logging.getLogger(__name__)


# ── Scored Entry ───────────────────────────────────────────────────────

@dataclass(order=True)
class ScoredHypothesis:
    """Heap entry: negative priority (min-heap acts as max-heap)."""
    neg_score: float
    seq: int = field(compare=True)
    hypothesis: ResearchHypothesis = field(compare=False)
    score_breakdown: Dict[str, float] = field(compare=False, default_factory=dict)


# ── Severity Impact Map ───────────────────────────────────────────────

IMPACT_WEIGHTS: Dict[str, float] = {
    "cmd_injection": 1.0,
    "deserialization": 0.95,
    "sqli": 0.9,
    "ssrf_chain": 0.95,
    "ssrf": 0.85,
    "path_traversal": 0.7,
    "ssti": 0.8,
    "xxe": 0.8,
    "xss": 0.6,
    "dom_xss": 0.55,
    "csrf": 0.5,
    "auth_bypass": 0.9,
    "file_upload": 0.8,
    "nosql_injection": 0.75,
    "prototype_pollution": 0.7,
}


# ── ExperimentQueue ───────────────────────────────────────────────────

class ExperimentQueue:
    """
    Priority queue for hypothesis-driven experiments.

    Usage:
        queue = ExperimentQueue(memory, extractor)
        queue.enqueue(validated_hypotheses)
        while not queue.is_empty():
            h = queue.dequeue()
            # execute experiment
    """

    def __init__(
        self,
        research_memory: ResearchMemory,
        observation_extractor: Any = None,
        max_size: int = 20,
    ):
        self._memory = research_memory
        self._extractor = observation_extractor
        self._max_size = max_size
        self._heap: List[ScoredHypothesis] = []
        self._seq = 0
        self._lock = threading.Lock()
        self._exposure_cache: Dict[str, float] = {}

    def enqueue(self, hypotheses: List[ResearchHypothesis]) -> int:
        """Add hypotheses to the queue, scoring and limiting to max_size."""
        added = 0
        with self._lock:
            # Refresh exposure cache
            if self._extractor:
                try:
                    self._exposure_cache = self._extractor.compute_exposure_scores()
                except Exception:
                    pass

            for h in hypotheses:
                if len(self._heap) >= self._max_size:
                    break
                score, breakdown = self._compute_score(h)
                self._seq += 1
                entry = ScoredHypothesis(
                    neg_score=-score,
                    seq=self._seq,
                    hypothesis=h,
                    score_breakdown=breakdown,
                )
                heapq.heappush(self._heap, entry)
                added += 1

        logger.info("Enqueued %d hypotheses (queue size: %d)", added, len(self._heap))
        return added

    def dequeue(self) -> Optional[ResearchHypothesis]:
        """Remove and return the highest-priority hypothesis."""
        with self._lock:
            if not self._heap:
                return None
            entry = heapq.heappop(self._heap)
            return entry.hypothesis

    def peek(self) -> Optional[ResearchHypothesis]:
        """View the highest-priority hypothesis without removing it."""
        with self._lock:
            if not self._heap:
                return None
            return self._heap[0].hypothesis

    def rerank(self):
        """Recompute scores and rebuild the heap with latest data."""
        with self._lock:
            if self._extractor:
                try:
                    self._exposure_cache = self._extractor.compute_exposure_scores()
                except Exception:
                    pass

            new_heap = []
            for entry in self._heap:
                score, breakdown = self._compute_score(entry.hypothesis)
                new_heap.append(ScoredHypothesis(
                    neg_score=-score,
                    seq=entry.seq,
                    hypothesis=entry.hypothesis,
                    score_breakdown=breakdown,
                ))
            heapq.heapify(new_heap)
            self._heap = new_heap
        logger.debug("Reranked %d queued hypotheses", len(self._heap))

    def size(self) -> int:
        with self._lock:
            return len(self._heap)

    def is_empty(self) -> bool:
        with self._lock:
            return len(self._heap) == 0

    def get_queue_snapshot(self) -> List[Dict[str, Any]]:
        """Return ordered snapshot of queue contents with scores."""
        with self._lock:
            sorted_entries = sorted(self._heap)
            return [
                {
                    "hypothesis_id": e.hypothesis.hypothesis_id,
                    "title": e.hypothesis.title,
                    "vuln_class": e.hypothesis.vuln_class,
                    "priority_score": round(-e.neg_score, 4),
                    "breakdown": e.score_breakdown,
                }
                for e in sorted_entries
            ]

    def clear(self):
        with self._lock:
            self._heap.clear()

    # ── Scoring ────────────────────────────────────────────────────────

    def _compute_score(self, h: ResearchHypothesis) -> tuple:
        """
        Composite priority score:
            confidence × exposure × impact
        """
        confidence = max(0.0, min(1.0, h.confidence))
        impact = IMPACT_WEIGHTS.get(h.vuln_class, 0.5)

        # Exposure: average across target nodes, fallback 0.5
        exposures = []
        for nid in h.target_nodes:
            exp = self._exposure_cache.get(nid)
            if exp is not None:
                exposures.append(exp)
        exposure = sum(exposures) / len(exposures) if exposures else 0.5

        score = confidence * exposure * impact

        breakdown = {
            "confidence": round(confidence, 3),
            "exposure": round(exposure, 3),
            "impact": round(impact, 3),
            "composite": round(score, 4),
        }

        return score, breakdown
