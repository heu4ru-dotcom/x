"""
ExperimentRunner — Experiment design, execution, and validation (Phase 11).

Takes a ResearchHypothesis and converts it into a concrete SecurityExperiment,
executes it via the AttackEngine, and produces an ExperimentResult.

Lifecycle:
  1. design_experiment()  → SecurityExperiment
  2. reserve budget       → BudgetReservation
  3. execute()            → ExperimentResult (raw)
  4. release budget
  5. validate_result()    → ExperimentResult (validated)
"""

import asyncio
import logging
import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

from core.research_memory import (
    ResearchHypothesis,
    LearnedStrategy,
    ExperimentStatus,
    HypothesisStatus,
)
from core.payload_generator import PayloadGenerator, PayloadContext, GeneratedPayload
from core.research_budget_controller import ResearchBudgetController, BudgetReservation

logger = logging.getLogger(__name__)


# ── Data Models ────────────────────────────────────────────────────────

@dataclass
class SecurityExperiment:
    experiment_id: str
    hypothesis_id: str
    target_url: str
    method: str = "GET"
    param_name: str = ""
    param_type: str = "query"
    payloads: List[GeneratedPayload] = field(default_factory=list)
    max_requests: int = 20
    timeout_seconds: int = 30
    expected_indicators: List[str] = field(default_factory=list)
    control_baseline: Optional[Dict] = None
    status: str = ExperimentStatus.DESIGNED.value
    budget_reservation: Optional[BudgetReservation] = None


@dataclass
class ExperimentResult:
    experiment_id: str
    hypothesis_id: str
    status: str = ExperimentStatus.COMPLETED.value
    findings: List[Dict[str, Any]] = field(default_factory=list)
    payloads_sent: int = 0
    payloads_effective: int = 0
    response_anomalies: List[Dict] = field(default_factory=list)
    duration_seconds: float = 0.0
    confidence: float = 0.0
    evidence_artifacts: List[str] = field(default_factory=list)
    learned_strategy: Optional[LearnedStrategy] = None
    budget_consumed: int = 0
    strategy_used: str = ""


# ── ExperimentRunner ──────────────────────────────────────────────────

class ExperimentRunner:
    """Design, execute, and validate security experiments."""

    def __init__(
        self,
        ctx: Any,
        payload_generator: PayloadGenerator,
        research_memory: Any,
        budget_controller: ResearchBudgetController,
    ):
        self._ctx = ctx
        self._generator = payload_generator
        self._memory = research_memory
        self._budget = budget_controller

    def design_experiment(self, hypothesis: ResearchHypothesis) -> SecurityExperiment:
        """
        Convert a ResearchHypothesis into a concrete SecurityExperiment.

        Resolves target URL, selects parameters, generates payloads,
        and sets the request budget.
        """
        graph = getattr(self._ctx, "attack_graph", None)

        # Resolve target
        target_url = self._resolve_target(hypothesis, graph)
        param_name, param_type = self._resolve_parameter(hypothesis, graph)

        # Build context for payload generation
        context = PayloadContext(
            technology=self._resolve_technology(hypothesis, graph),
            param_type=param_type,
            content_type=self._guess_content_type(param_type),
            waf_detected=self._detect_waf(),
            db_type=self._guess_db_type(hypothesis, graph),
            os_type=self._guess_os_type(graph),
        )

        # Generate payloads
        payloads = self._generator.generate(
            hypothesis,
            context,
            count=hypothesis.required_payloads,
        )

        # Collect expected indicators
        indicators = list({p.expected_indicator for p in payloads if p.expected_indicator})

        experiment = SecurityExperiment(
            experiment_id=f"e-{uuid.uuid4().hex[:8]}",
            hypothesis_id=hypothesis.hypothesis_id,
            target_url=target_url,
            method="POST" if param_type in ("json", "form") else "GET",
            param_name=param_name,
            param_type=param_type,
            payloads=payloads,
            max_requests=min(len(payloads), hypothesis.required_payloads),
            timeout_seconds=30,
            expected_indicators=indicators,
        )

        logger.info(
            "Designed experiment %s: %s %s (param=%s, payloads=%d)",
            experiment.experiment_id,
            experiment.method,
            experiment.target_url,
            experiment.param_name,
            len(experiment.payloads),
        )
        return experiment

    async def execute(self, experiment: SecurityExperiment) -> ExperimentResult:
        """
        Execute the experiment by sending payloads via AttackEngine.

        Returns raw ExperimentResult (not yet validated).
        """
        # Reserve budget
        reservation = self._budget.reserve(experiment.experiment_id, experiment.max_requests)
        if not reservation:
            return ExperimentResult(
                experiment_id=experiment.experiment_id,
                hypothesis_id=experiment.hypothesis_id,
                status=ExperimentStatus.BUDGET_DENIED.value,
            )
        experiment.budget_reservation = reservation
        experiment.status = ExperimentStatus.BUDGET_RESERVED.value

        # Capture baseline
        baseline = await self._get_baseline(experiment)
        experiment.control_baseline = baseline

        # Execute payloads
        experiment.status = ExperimentStatus.RUNNING.value
        findings = []
        anomalies = []
        sent = 0
        effective = 0
        strategies_used = set()
        start = time.monotonic()

        for gp in experiment.payloads:
            if sent >= experiment.max_requests:
                break
            if self._budget.should_pause():
                logger.info("Budget pause triggered, stopping experiment %s", experiment.experiment_id)
                break

            try:
                response = await self._send_payload(experiment, gp)
                sent += 1

                # Detect findings
                findings_for_payload = self._analyze_response(
                    gp, response, baseline, experiment.expected_indicators
                )
                if findings_for_payload:
                    effective += 1
                    findings.extend(findings_for_payload)

                # Detect anomalies
                anomaly = self._detect_anomaly(response, baseline)
                if anomaly:
                    anomalies.append(anomaly)

                strategies_used.add(f"{gp.strategy_name}:{gp.strategy_version}")

            except Exception as e:
                logger.debug("Payload send failed: %s", e)

        duration = time.monotonic() - start

        # Release budget
        self._budget.release(reservation, sent)

        result = ExperimentResult(
            experiment_id=experiment.experiment_id,
            hypothesis_id=experiment.hypothesis_id,
            status=ExperimentStatus.COMPLETED.value,
            findings=findings,
            payloads_sent=sent,
            payloads_effective=effective,
            response_anomalies=anomalies,
            duration_seconds=round(duration, 2),
            confidence=self._calculate_confidence(findings, sent),
            budget_consumed=sent,
            strategy_used=", ".join(strategies_used) if strategies_used else "unknown",
        )

        # Derive learned strategy if effective
        if effective > 0:
            result.learned_strategy = self._derive_strategy(experiment, result)

        logger.info(
            "Experiment %s completed: %d sent, %d effective, confidence %.2f",
            result.experiment_id, sent, effective, result.confidence,
        )
        return result

    def validate_result(self, result: ExperimentResult) -> ExperimentResult:
        """
        Post-process the result:
        1. Apply FalsePositiveFilter to findings
        2. Assign final confidence
        """
        fp_filter = getattr(self._ctx, "fp_filter", None)
        if fp_filter and result.findings:
            try:
                result.findings = fp_filter.filter_findings(result.findings)
            except Exception as e:
                logger.debug("FP filter failed: %s", e)

        # Recalculate confidence after filtering
        result.confidence = self._calculate_confidence(result.findings, result.payloads_sent)
        return result

    # ── Internal: Target Resolution ────────────────────────────────────

    def _resolve_target(self, hypothesis: ResearchHypothesis, graph: Any) -> str:
        """Resolve the target URL from hypothesis target nodes."""
        base_url = getattr(self._ctx, "base_url", "")
        if graph:
            from core.graph_entities import NodeType
            for nid in hypothesis.target_nodes:
                node = graph.repo.get_node(nid) if hasattr(graph.repo, 'get_node') else None
                if node and getattr(node, "node_type", None) == NodeType.ENDPOINT:
                    path = getattr(node, "path", "/")
                    return f"{base_url}{path}" if not path.startswith("http") else path
        return base_url or "http://localhost"

    def _resolve_parameter(self, hypothesis: ResearchHypothesis, graph: Any) -> tuple:
        """Resolve parameter name and type from target nodes."""
        if graph:
            from core.graph_entities import NodeType
            for nid in hypothesis.target_nodes:
                node = graph.repo.get_node(nid) if hasattr(graph.repo, 'get_node') else None
                if node and getattr(node, "node_type", None) == NodeType.PARAMETER:
                    return (
                        getattr(node, "param_name", "q"),
                        getattr(node, "param_type", "query"),
                    )
        return ("q", "query")

    def _resolve_technology(self, hypothesis: ResearchHypothesis, graph: Any) -> str:
        if graph:
            from core.graph_entities import NodeType
            for nid in hypothesis.target_nodes:
                node = graph.repo.get_node(nid) if hasattr(graph.repo, 'get_node') else None
                if node and getattr(node, "node_type", None) == NodeType.TECHNOLOGY:
                    return getattr(node, "tech_name", "")
        return ""

    def _guess_content_type(self, param_type: str) -> str:
        return {
            "json": "application/json",
            "form": "application/x-www-form-urlencoded",
            "query": "text/html",
        }.get(param_type, "text/html")

    def _detect_waf(self) -> bool:
        return False  # Placeholder — future integration with proxy intelligence

    def _guess_db_type(self, hypothesis: ResearchHypothesis, graph: Any) -> str:
        return ""  # Placeholder — inferred from technology stack

    def _guess_os_type(self, graph: Any) -> str:
        if graph:
            from core.graph_entities import NodeType
            for host in graph.repo.get_nodes_by_type(NodeType.HOST):
                os_guess = getattr(host, "os_guess", "")
                if os_guess:
                    return "windows" if "windows" in os_guess.lower() else "linux"
        return "linux"

    # ── Internal: Execution ────────────────────────────────────────────

    async def _get_baseline(self, experiment: SecurityExperiment) -> Dict[str, Any]:
        """Send a clean request to establish baseline response."""
        try:
            attack_engine = getattr(self._ctx, "attack_engine", None)
            if attack_engine and hasattr(attack_engine, "_send_request"):
                resp = await attack_engine._send_request(
                    url=experiment.target_url,
                    method=experiment.method,
                    params={experiment.param_name: "baseline_value"} if experiment.param_type == "query" else {},
                    body=None,
                    method_type=experiment.method,
                )
                return resp
        except Exception as e:
            logger.debug("Baseline request failed: %s", e)
        return {"status": 200, "text": "", "headers": {}}

    async def _send_payload(self, experiment: SecurityExperiment, gp: GeneratedPayload) -> Dict[str, Any]:
        """Send a single payload via the AttackEngine."""
        attack_engine = getattr(self._ctx, "attack_engine", None)
        if not attack_engine or not hasattr(attack_engine, "_send_request"):
            return {"status": 200, "text": "", "headers": {}}

        params = {}
        body = None
        if experiment.param_type == "query":
            params = {experiment.param_name: gp.payload}
        elif experiment.param_type in ("form", "json"):
            body = {experiment.param_name: gp.payload}

        return await attack_engine._send_request(
            url=experiment.target_url,
            method=experiment.method,
            params=params,
            body=body,
            method_type=experiment.method,
        )

    # ── Internal: Analysis ─────────────────────────────────────────────

    def _analyze_response(
        self,
        gp: GeneratedPayload,
        response: Dict[str, Any],
        baseline: Dict[str, Any],
        indicators: List[str],
    ) -> List[Dict[str, Any]]:
        """Check response for vulnerability indicators."""
        findings = []
        text = response.get("text", "")
        status = response.get("status", 200)

        for indicator in indicators:
            if indicator and indicator.lower() in text.lower():
                findings.append({
                    "type": gp.vuln_class,
                    "parameter": gp.payload[:80],
                    "payload": gp.payload,
                    "evidence": f"Indicator '{indicator}' found in response",
                    "severity": self._severity_for_class(gp.vuln_class),
                    "confidence": "high",
                    "source": "research_engine",
                    "strategy": f"{gp.strategy_name}:{gp.strategy_version}",
                })

        # Timing-based detection (for blind SQLi)
        # This is a simplified version — in production, would compare with baseline timing
        if gp.vuln_class == "sqli" and "SLEEP" in gp.payload.upper():
            baseline_len = len(baseline.get("text", ""))
            resp_len = len(text)
            if abs(resp_len - baseline_len) > baseline_len * 0.5 and baseline_len > 0:
                findings.append({
                    "type": "blind_sqli",
                    "parameter": gp.payload[:80],
                    "payload": gp.payload,
                    "evidence": "Response length anomaly suggests blind SQL injection",
                    "severity": "high",
                    "confidence": "medium",
                    "source": "research_engine",
                })

        return findings

    def _detect_anomaly(self, response: Dict[str, Any], baseline: Dict[str, Any]) -> Optional[Dict]:
        """Detect significant deviations from baseline."""
        base_status = baseline.get("status", 200)
        resp_status = response.get("status", 200)
        if resp_status != base_status and resp_status >= 500:
            return {"type": "status_anomaly", "baseline": base_status, "actual": resp_status}
        return None

    def _calculate_confidence(self, findings: List[Dict], total_sent: int) -> float:
        if total_sent == 0:
            return 0.0
        if not findings:
            return 0.0
        hit_rate = len(findings) / total_sent
        max_confidence = max(
            (1.0 if f.get("confidence") == "high" else 0.6 for f in findings),
            default=0.5,
        )
        return round(min(1.0, hit_rate * 2 + max_confidence * 0.5), 2)

    def _severity_for_class(self, vuln_class: str) -> str:
        return {
            "sqli": "high",
            "blind_sqli": "high",
            "cmd_injection": "critical",
            "xss": "medium",
            "path_traversal": "high",
            "ssrf": "high",
            "ssrf_chain": "critical",
        }.get(vuln_class, "medium")

    def _derive_strategy(self, experiment: SecurityExperiment, result: ExperimentResult) -> LearnedStrategy:
        """Create a LearnedStrategy from successful experiment results."""
        effective_payloads = [
            f.get("payload", "") for f in result.findings if f.get("payload")
        ]
        effective_mutations = []
        for gp in experiment.payloads:
            if gp.payload in effective_payloads:
                effective_mutations.extend(gp.mutation_chain)

        return LearnedStrategy(
            strategy_id=f"s-{uuid.uuid4().hex[:8]}",
            vuln_class=getattr(experiment.payloads[0], "vuln_class", "unknown") if experiment.payloads else "unknown",
            technology_context=self._resolve_technology(
                ResearchHypothesis(
                    hypothesis_id=experiment.hypothesis_id,
                    title="", vuln_class="", target_nodes=[], rationale=""
                ),
                getattr(self._ctx, "attack_graph", None),
            ),
            effective_payloads=effective_payloads[:10],
            effective_mutations=list(set(effective_mutations)),
            success_rate=round(result.payloads_effective / max(result.payloads_sent, 1), 3),
            sample_size=result.payloads_sent,
        )
