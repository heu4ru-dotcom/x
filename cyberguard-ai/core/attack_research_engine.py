"""
AttackResearchEngine — Top-level orchestrator for the Autonomous
Security Research Engine (Phase 11).

Manages the full research cycle:
  Observation → Hypothesis → Validation → Budget → Experiment → Learning

Entry points:
  - ScanEngine (automatic, after RT3 when research mode is enabled)
  - API / CLI  (on-demand standalone research)

Integration:
  - Reads:  AttackSurfaceGraph, StrategyOptimizer, CorrelationEngine
  - Writes: EvidenceEngine, LearningEngine, ResearchMemory
  - Uses:   AttackEngine (delegated execution), ResearchBudgetController
"""

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.research_memory import (
    ResearchMemory,
    ResearchHypothesis,
    HypothesisStatus,
)
from core.hypothesis_engine import HypothesisEngine, ObservationSet
from core.hypothesis_validator import HypothesisValidator
from core.payload_generator import PayloadGenerator
from core.experiment_runner import ExperimentRunner, ExperimentResult
from core.research_budget_controller import ResearchBudgetController

logger = logging.getLogger(__name__)


# ── Scope Guard ────────────────────────────────────────────────────────

class ResearchScopeGuard:
    """Ensures no experiment targets outside the authorized scope."""

    def __init__(self, ctx: Any):
        self._target_host = getattr(ctx, "target_host", "")
        self._base_url = getattr(ctx, "base_url", "")

    def is_in_scope(self, url: str) -> bool:
        if not self._target_host:
            return True  # No scope restriction
        from urllib.parse import urlparse
        parsed = urlparse(url)
        host = parsed.hostname or ""
        return host == self._target_host or host in ("localhost", "127.0.0.1")

    def validate_experiment(self, experiment: Any) -> bool:
        url = getattr(experiment, "target_url", "")
        return self.is_in_scope(url)


# ── Cycle Report ──────────────────────────────────────────────────────

@dataclass
class ResearchCycleReport:
    """Summary of a complete research cycle."""
    cycle_id: int = 0
    hypotheses_generated: int = 0
    hypotheses_validated: int = 0
    hypotheses_rejected: int = 0
    experiments_executed: int = 0
    experiments_successful: int = 0
    novel_findings: int = 0
    total_payloads_sent: int = 0
    total_budget_consumed: int = 0
    duration_seconds: float = 0.0
    strategies_used: List[str] = field(default_factory=list)
    validation_report: Optional[Dict] = None
    budget_report: Optional[Dict] = None
    findings: List[Dict[str, Any]] = field(default_factory=list)
    learned_strategies: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cycle_id": self.cycle_id,
            "hypotheses_generated": self.hypotheses_generated,
            "hypotheses_validated": self.hypotheses_validated,
            "hypotheses_rejected": self.hypotheses_rejected,
            "experiments_executed": self.experiments_executed,
            "experiments_successful": self.experiments_successful,
            "novel_findings": self.novel_findings,
            "total_payloads_sent": self.total_payloads_sent,
            "total_budget_consumed": self.total_budget_consumed,
            "duration_seconds": self.duration_seconds,
            "strategies_used": self.strategies_used,
            "validation_report": self.validation_report,
            "budget_report": self.budget_report,
            "findings": self.findings,
            "learned_strategies": self.learned_strategies,
        }


# ── Main Engine ────────────────────────────────────────────────────────

class AttackResearchEngine:
    """
    Top-level orchestrator for autonomous security research.

    Usage:
        engine = AttackResearchEngine(ctx)
        report = await engine.run_research_cycle()
    """

    def __init__(self, ctx: Any):
        self._ctx = ctx
        self._cycle_count = 0
        self._all_reports: List[ResearchCycleReport] = []

        # Sub-components (resolved from ctx or created)
        self._memory: ResearchMemory = getattr(ctx, "_research_memory", None) or ResearchMemory()
        self._budget: ResearchBudgetController = getattr(ctx, "research_budget", None)
        self._validator: HypothesisValidator = getattr(ctx, "hypothesis_validator", None)

        strategy_opt = getattr(ctx, "strategy_optimizer", None)
        self._hypothesis_engine = HypothesisEngine(self._memory, strategy_opt)
        self._payload_generator = PayloadGenerator(research_memory=self._memory)

        if not self._budget:
            research_cfg = {}
            if hasattr(ctx, "config") and ctx.config:
                research_cfg = getattr(ctx.config, "get", lambda *a: {})(
                    "research", {}
                ) if callable(getattr(ctx.config, "get", None)) else {}
            self._budget = ResearchBudgetController(ctx, research_cfg)

        self._runner = ExperimentRunner(ctx, self._payload_generator, self._memory, self._budget)

        if not self._validator:
            correlation = getattr(ctx, "correlation_engine", None)
            self._validator = HypothesisValidator(self._memory, correlation)

        self._scope_guard = ResearchScopeGuard(ctx)

    async def run_research_cycle(
        self,
        max_hypotheses: int = 20,
        max_experiments: int = 50,
        time_budget_seconds: int = 300,
    ) -> ResearchCycleReport:
        """Execute one research cycle (Rev 3 / Distributed)."""
        self._cycle_count += 1
        report = ResearchCycleReport(cycle_id=self._cycle_count)
        start = time.monotonic()

        logger.info("═══ Research Cycle %d START (Phase 11 Rev 3) ═══", self._cycle_count)

        # ── 1. Extract observations ────────────────────────────────────
        observations = self._extract_observations()
        if not observations:
            logger.info("No observations extracted.")
            report.duration_seconds = round(time.monotonic() - start, 2)
            return report

        # ── 2. Generate hypotheses ─────────────────────────────────────
        raw_hypotheses = self._hypothesis_engine.generate(observations)
        raw_hypotheses = raw_hypotheses[:max_hypotheses]
        report.hypotheses_generated = len(raw_hypotheses)

        # ── 3. Validate hypotheses ─────────────────────────────────────
        validated = self._validator.validate(raw_hypotheses)
        report.hypotheses_validated = len(validated)
        report.hypotheses_rejected = report.hypotheses_generated - len(validated)

        # ── 4. Distributed check (Phase 12) ────────────────────────────
        coordinator = getattr(self._ctx, "research_coordinator", None)
        if coordinator:
            logger.info("Delegating to Distributed ResearchCoordinator")
            dist_report = await coordinator.submit_hypotheses(validated, self._runner)
            
            # Map ClusterResearchReport to ResearchCycleReport
            report.experiments_executed = dist_report.total_experiments_completed
            report.novel_findings = dist_report.total_findings
            report.findings = dist_report.findings
            report.total_budget_consumed = dist_report.budget_consumed
            report.duration_seconds = dist_report.duration_seconds
            
            # Record summary findings in Local Evidence Engine
            for f in dist_report.findings:
                self._record_finding_to_evidence(f, report)
                
            self._feed_learnings(report)
            return report

        # ── 5. Local Execution (Phase 11) with ExperimentQueue ─────────
        queue = getattr(self._ctx, "experiment_queue", None)
        to_test = validated
        if queue:
            queue.enqueue(validated)
            to_test = []
            while not queue.is_empty() and len(to_test) < max_experiments:
                to_test.append(queue.dequeue())

        all_strategies = set()
        experiment_count = 0

        for hypothesis in to_test:
            # Budget and Time checks
            if self._budget.is_budget_exhausted(): break
            if time.monotonic() - start >= time_budget_seconds: break
            
            try:
                experiment = self._runner.design_experiment(hypothesis)
                if not self._scope_guard.validate_experiment(experiment): continue

                hypothesis.status = HypothesisStatus.TESTING.value
                self._memory.record_hypothesis(hypothesis)

                result = await self._runner.execute(experiment)
                experiment_count += 1
                
                result = self._runner.validate_result(result)
                self._record_outcome(hypothesis, result, report, all_strategies)

            except Exception as e:
                logger.warning("Local execution failed: %s", e)
                continue

        self._feed_learnings(report)
        scan_id = getattr(self._ctx, "scan_id", "unknown")
        self._memory.create_snapshot(scan_id)
        self._memory.save()

        report.duration_seconds = round(time.monotonic() - start, 2)
        report.strategies_used = list(all_strategies)
        self._all_reports.append(report)
        return report

    def get_research_summary(self) -> Dict[str, Any]:
        """Aggregate summary across all research cycles."""
        total_findings = sum(r.novel_findings for r in self._all_reports)
        total_experiments = sum(r.experiments_executed for r in self._all_reports)
        total_hypotheses = sum(r.hypotheses_generated for r in self._all_reports)
        return {
            "cycles_completed": self._cycle_count,
            "total_hypotheses": total_hypotheses,
            "total_experiments": total_experiments,
            "total_novel_findings": total_findings,
            "memory_stats": self._memory.get_research_stats(),
            "latest_report": self._all_reports[-1].to_dict() if self._all_reports else None,
        }

    # ── Internal ───────────────────────────────────────────────────────

    def _extract_observations(self) -> Optional[ObservationSet]:
        """Extract observation signals using Phase 11 Rev 3 ObservationExtractor."""
        extractor = getattr(self._ctx, "observation_extractor", None)
        if extractor:
            try:
                graph = getattr(self._ctx, "attack_graph", None)
                return extractor.extract(graph)
            except Exception as e:
                logger.error("Phase 11 Rev 3 extraction failed: %s", e)
        
        # Fallback to legacy extraction
        graph = getattr(self._ctx, "attack_graph", None)
        if not graph:
            logger.warning("No AttackSurfaceGraph available for research.")
            return None

        try:
            from core.graph_entities import NodeType
            from core.observation_extractor import ObservationSet as ObsSet
            return ObsSet(
                technologies=graph.repo.get_nodes_by_type(NodeType.TECHNOLOGY),
                endpoints=graph.repo.get_nodes_by_type(NodeType.ENDPOINT),
                parameters=graph.repo.get_nodes_by_type(NodeType.PARAMETER),
                existing_vulns=graph.repo.get_nodes_by_type(NodeType.VULNERABILITY),
                services=graph.repo.get_nodes_by_type(NodeType.SERVICE),
            )
        except Exception as e:
            logger.error("Legacy extraction failed: %s", e)
            return None

    def _record_finding_to_evidence(self, finding: Dict, report: ResearchCycleReport):
        """Helper to emit findings to EvidenceEngine."""
        evidence_engine = getattr(self._ctx, "evidence_engine", None)
        if evidence_engine:
            try:
                evidence_engine.ingest_evidence([{
                    "tool": "research_engine",
                    "phase": "RESEARCH",
                    "finding": finding,
                    "source": "research_engine",
                }], iteration=900 + self._cycle_count)
            except Exception: pass

    def _record_outcome(
        self,
        hypothesis: ResearchHypothesis,
        result: ExperimentResult,
        report: ResearchCycleReport,
        all_strategies: set,
    ):
        """Record the experiment outcome in memory and report."""
        report.experiments_executed += 1
        report.total_payloads_sent += result.payloads_sent
        report.total_budget_consumed += result.budget_consumed

        if result.strategy_used:
            all_strategies.add(result.strategy_used)

        # Record in memory
        self._memory.record_result({
            "experiment_id": result.experiment_id,
            "hypothesis_id": result.hypothesis_id,
            "payloads_sent": result.payloads_sent,
            "payloads_effective": result.payloads_effective,
            "duration_seconds": result.duration_seconds,
            "budget_consumed": result.budget_consumed,
            "status": result.status,
            "strategy_used": result.strategy_used,
        })

        # Update hypothesis status
        if result.findings and result.confidence >= 0.7:
            self._memory.update_hypothesis_status(
                hypothesis.hypothesis_id, HypothesisStatus.CONFIRMED.value
            )
            report.experiments_successful += 1
            report.novel_findings += len(result.findings)
            report.findings.extend(result.findings)

            # Record strategy
            if result.learned_strategy:
                from dataclasses import asdict
                self._memory.record_strategy(result.learned_strategy)
                report.learned_strategies.append(asdict(result.learned_strategy))
        else:
            self._memory.update_hypothesis_status(
                hypothesis.hypothesis_id, HypothesisStatus.REFUTED.value
            )

        # Emit to EvidenceEngine
        evidence_engine = getattr(self._ctx, "evidence_engine", None)
        if evidence_engine and result.findings:
            try:
                evidence_list = [
                    {
                        "tool": "research_engine",
                        "phase": "RESEARCH",
                        "finding": f,
                        "source": "research_engine",
                    }
                    for f in result.findings
                ]
                evidence_engine.ingest_evidence(evidence_list, iteration=900 + self._cycle_count)
            except Exception as e:
                logger.debug("Evidence ingest failed: %s", e)

    def _feed_learnings(self, report: ResearchCycleReport):
        """Emit research outcomes to the LearningEngine."""
        learning_engine = getattr(self._ctx, "learning_engine", None)
        if not learning_engine:
            return

        lesson_repo = getattr(self._ctx, "lesson_repo", None)
        if not lesson_repo:
            return

        # Sync learned strategies to LessonRepository
        for ls in report.learned_strategies:
            try:
                lesson_repo.add_lesson("research_strategies", ls.get("vuln_class", "unknown"), {
                    "strategy_id": ls.get("strategy_id"),
                    "technology": ls.get("technology_context", ""),
                    "effective_payloads": ls.get("effective_payloads", []),
                    "success_rate": ls.get("success_rate", 0),
                    "source": "research_engine",
                })
            except Exception as e:
                logger.debug("LessonRepository sync failed: %s", e)

        try:
            lesson_repo.save_lessons()
        except Exception:
            pass
