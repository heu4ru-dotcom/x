"""
HypothesisEngine — Attack hypothesis generator for the Autonomous
Security Research Engine (Phase 11).

Generates ranked attack hypotheses from AttackSurfaceGraph observations
using pattern-matching rules, technology fingerprinting, and historical
success rates.

Inputs:  ObservationSet extracted from the graph
Outputs: Ranked List[ResearchHypothesis]
"""

import hashlib
import logging
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.research_memory import (
    ResearchMemory,
    ResearchHypothesis,
    HypothesisStatus,
)

logger = logging.getLogger(__name__)


# ── Observation Data Model ─────────────────────────────────────────────

@dataclass
class ObservationSet:
    """Signals extracted from AttackSurfaceGraph for hypothesis generation."""
    technologies: List[Any] = field(default_factory=list)
    endpoints: List[Any] = field(default_factory=list)
    parameters: List[Any] = field(default_factory=list)
    existing_vulns: List[Any] = field(default_factory=list)
    services: List[Any] = field(default_factory=list)
    graph_patterns: List[Dict[str, Any]] = field(default_factory=list)


# ── Hypothesis Generation Rules ───────────────────────────────────────

class HypothesisRule:
    """Base class for hypothesis generation rules."""

    def evaluate(self, observations: ObservationSet) -> List[ResearchHypothesis]:
        raise NotImplementedError


class SQLiOnJsonEndpoints(HypothesisRule):
    """POST endpoints with JSON bodies may be vulnerable to blind SQLi."""

    def evaluate(self, observations: ObservationSet) -> List[ResearchHypothesis]:
        results = []
        for ep in observations.endpoints:
            method = getattr(ep, "method", "GET")
            content_type = getattr(ep, "content_type", "")
            if method.upper() == "POST" and ("json" in content_type.lower() or not content_type):
                params = [
                    p for p in observations.parameters
                    if getattr(p, "endpoint_id", "") == getattr(ep, "node_id", "")
                ]
                if params:
                    results.append(ResearchHypothesis(
                        hypothesis_id=f"h-{uuid.uuid4().hex[:8]}",
                        title=f"Blind SQLi via JSON body on {getattr(ep, 'path', '?')}",
                        vuln_class="sqli",
                        target_nodes=[getattr(ep, "node_id", "")],
                        rationale="POST endpoint with JSON body parameters — candidate for blind SQLi",
                        confidence=0.6,
                        priority=2,
                        required_payloads=12,
                    ))
        return results


class XSSOnReflectedParams(HypothesisRule):
    """GET parameters on HTML endpoints may reflect user input."""

    def evaluate(self, observations: ObservationSet) -> List[ResearchHypothesis]:
        results = []
        for ep in observations.endpoints:
            content_type = getattr(ep, "content_type", "")
            if "html" in content_type.lower() or not content_type:
                params = [
                    p for p in observations.parameters
                    if getattr(p, "endpoint_id", "") == getattr(ep, "node_id", "")
                    and getattr(p, "param_type", "") == "query"
                ]
                for param in params:
                    results.append(ResearchHypothesis(
                        hypothesis_id=f"h-{uuid.uuid4().hex[:8]}",
                        title=f"Reflected XSS on {getattr(ep, 'path', '?')} via {getattr(param, 'param_name', '?')}",
                        vuln_class="xss",
                        target_nodes=[getattr(ep, "node_id", ""), getattr(param, "node_id", "")],
                        rationale="GET parameter on HTML-serving endpoint — may reflect input",
                        confidence=0.5,
                        priority=3,
                        required_payloads=8,
                    ))
        return results


class PathTraversalOnFileParams(HypothesisRule):
    """Parameters with file-like names (file, path, doc, page) may allow traversal."""

    FILE_PARAM_NAMES = {"file", "path", "doc", "page", "template", "include", "dir", "folder", "load"}

    def evaluate(self, observations: ObservationSet) -> List[ResearchHypothesis]:
        results = []
        for param in observations.parameters:
            pname = getattr(param, "param_name", "").lower()
            if pname in self.FILE_PARAM_NAMES:
                results.append(ResearchHypothesis(
                    hypothesis_id=f"h-{uuid.uuid4().hex[:8]}",
                    title=f"Path traversal via '{pname}' parameter",
                    vuln_class="path_traversal",
                    target_nodes=[getattr(param, "node_id", "")],
                    rationale=f"Parameter name '{pname}' suggests file-path input",
                    confidence=0.55,
                    priority=2,
                    required_payloads=10,
                ))
        return results


class CmdInjectionOnSystemParams(HypothesisRule):
    """Parameters with system-like names may pass input to shell commands."""

    SYSTEM_PARAM_NAMES = {"cmd", "exec", "command", "run", "ping", "host", "ip", "query", "search"}

    def evaluate(self, observations: ObservationSet) -> List[ResearchHypothesis]:
        results = []
        for param in observations.parameters:
            pname = getattr(param, "param_name", "").lower()
            if pname in self.SYSTEM_PARAM_NAMES:
                results.append(ResearchHypothesis(
                    hypothesis_id=f"h-{uuid.uuid4().hex[:8]}",
                    title=f"Command injection via '{pname}' parameter",
                    vuln_class="cmd_injection",
                    target_nodes=[getattr(param, "node_id", "")],
                    rationale=f"Parameter name '{pname}' suggests system command input",
                    confidence=0.45,
                    priority=1,
                    required_payloads=8,
                ))
        return results


class SSRFChainExploitation(HypothesisRule):
    """If SSRF is already confirmed and internal hosts are visible, attempt chain exploitation."""

    def evaluate(self, observations: ObservationSet) -> List[ResearchHypothesis]:
        results = []
        ssrf_found = any(
            getattr(v, "vuln_type", "").lower() == "ssrf"
            for v in observations.existing_vulns
        )
        if ssrf_found:
            internal_hosts = [
                s for s in observations.services
                if "127.0.0.1" in getattr(s, "service_name", "")
                or "localhost" in getattr(s, "service_name", "")
            ]
            if internal_hosts:
                results.append(ResearchHypothesis(
                    hypothesis_id=f"h-{uuid.uuid4().hex[:8]}",
                    title="Internal service exploitation via confirmed SSRF",
                    vuln_class="ssrf_chain",
                    target_nodes=[getattr(s, "node_id", "") for s in internal_hosts],
                    rationale="SSRF confirmed + internal hosts detected → chain exploitation possible",
                    confidence=0.75,
                    priority=1,
                    required_payloads=6,
                ))
        return results


class TechSpecificProbing(HypothesisRule):
    """Generate probes for known technology-specific vulnerabilities."""

    TECH_PROBES = {
        "wordpress": ("sqli", "WordPress plugin-specific SQLi probing", 0.6),
        "jquery": ("xss", "jQuery DOM-based XSS via $.html() / append()", 0.5),
        "nginx": ("path_traversal", "nginx alias misconfiguration path traversal", 0.55),
        "apache": ("path_traversal", "Apache mod_rewrite bypass traversal", 0.5),
        "express": ("sqli", "Express.js ORM injection via JSON parameters", 0.55),
        "php": ("cmd_injection", "PHP shell_exec / system command injection", 0.5),
    }

    def evaluate(self, observations: ObservationSet) -> List[ResearchHypothesis]:
        results = []
        for tech in observations.technologies:
            name = getattr(tech, "tech_name", "").lower()
            for key, (vuln_class, title, conf) in self.TECH_PROBES.items():
                if key in name:
                    results.append(ResearchHypothesis(
                        hypothesis_id=f"h-{uuid.uuid4().hex[:8]}",
                        title=f"{title} ({getattr(tech, 'tech_name', key)})",
                        vuln_class=vuln_class,
                        target_nodes=[getattr(tech, "node_id", "")],
                        rationale=f"Technology {name} detected — known attack surface",
                        confidence=conf,
                        priority=2,
                        required_payloads=10,
                    ))
        return results


# ── Engine ─────────────────────────────────────────────────────────────

class HypothesisEngine:
    """
    Generate and rank attack hypotheses from graph observations.

    Uses rule-based generators and historical strategy data from
    ResearchMemory + StrategyOptimizer.
    """

    DEFAULT_RULES: List[HypothesisRule] = [
        SQLiOnJsonEndpoints(),
        XSSOnReflectedParams(),
        PathTraversalOnFileParams(),
        CmdInjectionOnSystemParams(),
        SSRFChainExploitation(),
        TechSpecificProbing(),
    ]

    def __init__(
        self,
        research_memory: ResearchMemory,
        strategy_optimizer: Any = None,
        rules: Optional[List[HypothesisRule]] = None,
    ):
        self._memory = research_memory
        self._optimizer = strategy_optimizer
        self._rules = rules if rules is not None else list(self.DEFAULT_RULES)

    def generate(self, observations: ObservationSet) -> List[ResearchHypothesis]:
        """Run all hypothesis rules against the observation set."""
        all_hypotheses: List[ResearchHypothesis] = []

        for rule in self._rules:
            try:
                hypotheses = rule.evaluate(observations)
                all_hypotheses.extend(hypotheses)
            except Exception as e:
                logger.warning("Hypothesis rule %s failed: %s", type(rule).__name__, e)

        logger.info("Generated %d raw hypotheses from %d rules", len(all_hypotheses), len(self._rules))
        return self.rank(all_hypotheses)

    def rank(self, hypotheses: List[ResearchHypothesis]) -> List[ResearchHypothesis]:
        """
        Rank hypotheses by composite priority score.

        Score = (confidence × 0.4) + (severity_weight × 0.3) + (novelty × 0.2) + (cost_efficiency × 0.1)
        """
        scored = []
        for h in hypotheses:
            severity_weight = self._severity_weight(h.vuln_class)
            novelty = 1.0 if not self._memory.is_fingerprint_tested(h.fingerprint) else 0.0
            cost_efficiency = max(0.0, 1.0 - (h.required_payloads / 20.0))

            score = (
                h.confidence * 0.4
                + severity_weight * 0.3
                + novelty * 0.2
                + cost_efficiency * 0.1
            )
            scored.append((h, score))

        scored.sort(key=lambda x: x[1], reverse=True)
        return [h for h, _ in scored]

    def _severity_weight(self, vuln_class: str) -> float:
        weights = {
            "sqli": 0.9,
            "cmd_injection": 1.0,
            "ssrf": 0.85,
            "ssrf_chain": 1.0,
            "path_traversal": 0.7,
            "xss": 0.6,
            "deserialization": 0.95,
        }
        return weights.get(vuln_class, 0.5)
