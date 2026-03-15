"""
AttackChainEngine — Multi-step attack path analyzer.

Analyzes the AttackSurfaceGraph to detect chains of vulnerabilities
that allow an attacker to transition from discovery to compromise.
"""

import logging
from typing import List, Dict, Any, Optional
from core.graph_entities import NodeType

logger = logging.getLogger(__name__)

class AttackChain:
    def __init__(self, name: str, steps: List[str], final_impact: str, severity: str = "HIGH"):
        self.name = name
        self.steps = steps
        self.final_impact = final_impact
        self.severity = severity

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "steps": self.steps,
            "final_impact": self.final_impact,
            "severity": self.severity
        }

class AttackChainEngine:
    """
    Analyzes graph relationships to reconstruct complex attack scenarios.
    """

    def __init__(self, graph: Any):
        self._graph = graph

    def detect_chains(self) -> List[AttackChain]:
        """
        Scan the graph for known attack chain patterns.
        """
        if not self._graph:
            return []

        chains = []
        
        # 1. Pattern: Public Endpoint -> SQLi -> Credential Extraction
        vulns = self._graph.repo.get_nodes_by_type(NodeType.VULNERABILITY)
        sqli_vulns = [v for v in vulns if v.vuln_type.lower() == "sqli"]
        
        if sqli_vulns:
            chains.append(AttackChain(
                name="Database Exfiltration via SQL Injection",
                steps=[
                    "Discovery: Found injectable public endpoint",
                    "Exploit: Successful SQL injection on parameter",
                    "Goal: Extraction of database credentials or PII"
                ],
                final_impact="Full database compromise",
                severity="CRITICAL"
            ))

        # 2. Pattern: Missing CSP -> Parameter Reflection -> XSS -> Session Hijack
        xss_vulns = [v for v in vulns if v.vuln_type.lower() == "xss"]
        if xss_vulns:
            chains.append(AttackChain(
                name="Administrative Session Hijacking via XSS",
                steps=[
                    "Discovery: Found reflected parameter without XSS protection",
                    "Exploit: Delivered cross-site scripting payload",
                    "Goal: Stealing administrative session cookies"
                ],
                final_impact="Account Takeover",
                severity="HIGH"
            ))

        return chains

    def find_shortest_path_to_impact(self, start_node: Any, target_impact: str) -> Optional[List[Any]]:
        """
        Future implementation: BFS/DFS traversal to find paths to critical nodes.
        """
        return None
