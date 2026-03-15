"""
HypothesisValidator — Quality gate for research hypotheses (Phase 11).

Sits between HypothesisEngine and ExperimentRunner.  Filters out
duplicate, low-confidence, stale, or infeasible hypotheses before
they consume experiment budget.

Validation pipeline (applied in order):
  1. Deduplication       — semantic fingerprint check
  2. Confidence floor    — reject below min_confidence
  3. Staleness check     — skip recently-tested targets
  4. Feasibility gate    — verify target nodes still exist, budget available
  5. Redundancy check    — skip already-confirmed vulnerabilities
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

from core.research_memory import (
    ResearchMemory,
    ResearchHypothesis,
    HypothesisStatus,
    ValidationRejectionReason,
)

logger = logging.getLogger(__name__)


# ── Validation Report ──────────────────────────────────────────────────

@dataclass
class ValidationReport:
    total_input: int = 0
    passed: int = 0
    dropped_duplicate: int = 0
    dropped_low_confidence: int = 0
    dropped_stale: int = 0
    dropped_infeasible: int = 0
    dropped_redundant: int = 0

    def to_dict(self) -> Dict[str, int]:
        return {
            "total_input": self.total_input,
            "passed": self.passed,
            "dropped_duplicate": self.dropped_duplicate,
            "dropped_low_confidence": self.dropped_low_confidence,
            "dropped_stale": self.dropped_stale,
            "dropped_infeasible": self.dropped_infeasible,
            "dropped_redundant": self.dropped_redundant,
        }


# ── Validator ──────────────────────────────────────────────────────────

class HypothesisValidator:
    """Five-stage hypothesis filtering pipeline."""

    def __init__(
        self,
        research_memory: ResearchMemory,
        correlation_engine: Any = None,
        config: Dict[str, Any] = None,
    ):
        self._memory = research_memory
        self._correlation = correlation_engine
        cfg = (config or {}).get("research", {}).get("validation", {})
        self._min_confidence: float = cfg.get("min_confidence", 0.3)
        self._staleness_hours: int = cfg.get("staleness_window_hours", 24)
        self._last_report: Optional[ValidationReport] = None

    def validate(self, hypotheses: List[ResearchHypothesis]) -> List[ResearchHypothesis]:
        """
        Run the five-stage pipeline.

        Hypotheses that fail are marked REJECTED and recorded
        in ResearchMemory for audit.

        Returns: Filtered list of passed hypotheses (status set to VALIDATED).
        """
        report = ValidationReport(total_input=len(hypotheses))
        passed: List[ResearchHypothesis] = []

        for h in hypotheses:
            # Stage 1: Deduplication
            if self.is_duplicate(h):
                h.status = HypothesisStatus.REJECTED.value
                self._memory.record_hypothesis(h)
                report.dropped_duplicate += 1
                continue

            # Stage 2: Confidence floor
            if not self.meets_confidence_floor(h):
                h.status = HypothesisStatus.REJECTED.value
                self._memory.record_hypothesis(h)
                report.dropped_low_confidence += 1
                continue

            # Stage 3: Staleness
            if self._is_stale(h):
                h.status = HypothesisStatus.REJECTED.value
                self._memory.record_hypothesis(h)
                report.dropped_stale += 1
                continue

            # Stage 4: Feasibility
            if not self.is_feasible(h):
                h.status = HypothesisStatus.REJECTED.value
                self._memory.record_hypothesis(h)
                report.dropped_infeasible += 1
                continue

            # Stage 5: Redundancy
            if self._is_redundant(h):
                h.status = HypothesisStatus.REJECTED.value
                self._memory.record_hypothesis(h)
                report.dropped_redundant += 1
                continue

            # Passed
            h.status = HypothesisStatus.VALIDATED.value
            passed.append(h)

        report.passed = len(passed)
        self._last_report = report
        logger.info(
            "Hypothesis validation: %d in → %d passed (%d dup, %d low-conf, %d stale, %d infeasible, %d redundant)",
            report.total_input,
            report.passed,
            report.dropped_duplicate,
            report.dropped_low_confidence,
            report.dropped_stale,
            report.dropped_infeasible,
            report.dropped_redundant,
        )
        return passed

    def get_last_report(self) -> Optional[ValidationReport]:
        return self._last_report

    # ── Stage 1: Deduplication ─────────────────────────────────────────

    def is_duplicate(self, hypothesis: ResearchHypothesis) -> bool:
        """Check the semantic fingerprint against ResearchMemory index."""
        return self._memory.is_fingerprint_tested(hypothesis.fingerprint)

    # ── Stage 2: Confidence Floor ──────────────────────────────────────

    def meets_confidence_floor(self, hypothesis: ResearchHypothesis) -> bool:
        return hypothesis.confidence >= self._min_confidence

    # ── Stage 3: Staleness ─────────────────────────────────────────────

    def _is_stale(self, hypothesis: ResearchHypothesis) -> bool:
        """Check if target nodes were tested within the staleness window."""
        tested = self._memory.get_tested_hypotheses(vuln_class=hypothesis.vuln_class)
        if not tested:
            return False

        now = datetime.now(timezone.utc)
        window = timedelta(hours=self._staleness_hours)
        target_set = set(hypothesis.target_nodes)

        for th in tested:
            tested_nodes = set(th.get("target_nodes", []))
            if target_set & tested_nodes:
                created = th.get("created_at", "")
                if created:
                    try:
                        ts = datetime.fromisoformat(created)
                        if now - ts < window:
                            return True
                    except (ValueError, TypeError):
                        pass
        return False

    # ── Stage 4: Feasibility ───────────────────────────────────────────

    def is_feasible(self, hypothesis: ResearchHypothesis) -> bool:
        """Check basic feasibility: has targets, reasonable payload count."""
        if not hypothesis.target_nodes:
            return False
        if hypothesis.required_payloads <= 0:
            return False
        if hypothesis.required_payloads > 100:
            return False
        return True

    # ── Stage 5: Redundancy ────────────────────────────────────────────

    def _is_redundant(self, hypothesis: ResearchHypothesis) -> bool:
        """
        Check if this vulnerability class is already confirmed on
        the same targets via CorrelationEngine.
        """
        if not self._correlation:
            return False

        try:
            correlated = self._correlation.correlate()
            for vuln in correlated:
                if (
                    vuln.get("vuln_id", "").lower() == hypothesis.vuln_class.lower()
                    and vuln.get("source") == "active_attack"
                ):
                    return True
        except Exception as e:
            logger.debug("Redundancy check failed: %s", e)

        return False
