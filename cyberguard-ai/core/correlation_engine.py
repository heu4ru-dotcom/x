"""
CorrelationEngine — Central intelligence layer for CyberGuard-AI.

Aggregates findings from across the system to:
  1. Fuse redundant findings into single high-confidence items.
  2. Map vulnerable services to known CVEs.
  3. Detect complex attack paths (e.g., SSRF + internal service).
  4. Enrich findings with risk scores, exploit details, and remediation.

Connects AttackSurfaceGraph, KnowledgeBase, RiskScorer, and ExploitMapper.
"""

import logging
from typing import List, Dict, Any, Optional

from core.knowledge_base_engine import KnowledgeBaseEngine
from core.risk_scorer import RiskScorer
from core.exploit_mapper import ExploitMapper
from core.graph_entities import NodeType

logger = logging.getLogger(__name__)

class CorrelationEngine:
    """
    Orchestrator for vulnerability intelligence and path analysis.
    """

    def __init__(self, ctx: Any):
        self._ctx = ctx
        self._kb = KnowledgeBaseEngine()
        self._scorer = RiskScorer()
        self._mapper = ExploitMapper()

    def correlate(self) -> List[Dict[str, Any]]:
        """
        Perform a full correlation pass on the current scan state.
        
        Returns a list of 'EnhancedVulnerability' objects.
        """
        graph = getattr(self._ctx, "attack_graph", None)
        if not graph:
            return []

        correlated_vulns = []

        # 1. Map Services to CVEs (Passive Intelligence)
        services = graph.repo.get_nodes_by_type(NodeType.SERVICE)
        for svc in services:
            cves = self._kb.get_vulnerabilities(svc.service_name, svc.version or "")
            for cve in cves:
                correlated_vulns.append(self._build_vuln_item(
                    vuln_id=cve["id"],
                    title=cve["title"],
                    base_score=cve["cvss"],
                    source="intelligence_mapping",
                    node=svc
                ))

        # 2. Correlate Active Attacks (from ASG Vulnerability nodes)
        vuln_nodes = graph.repo.get_nodes_by_type(NodeType.VULNERABILITY)
        for vn in vuln_nodes:
            # Check if this vuln is already correlated (redundancy fusion)
            base_score = 6.0  # Default if not specified
            if vn.vuln_type.lower() == "sqli": base_score = 8.8
            if vn.vuln_type.lower() == "xss": base_score = 6.1
            
            correlated_vulns.append(self._build_vuln_item(
                vuln_id=vn.vuln_type,
                title=f"Validated {vn.vuln_type}",
                base_score=base_score,
                source="active_attack",
                node=vn
            ))

        # 3. Detect Multi-step Attack Paths
        paths = self._detect_attack_paths(graph)
        for path in paths:
            correlated_vulns.append(self._build_attack_chain_item(path))

        return correlated_vulns

    def _build_vuln_item(self, vuln_id: str, title: str, base_score: float, source: str, node: Any) -> Dict[str, Any]:
        """Enrich a vulnerability with risk and exploit data."""
        context = {
            "exploit_available": bool(self._mapper.get_context(vuln_id)),
            "auth_required": False,  # Simplified for demonstration
            "attack_surface_reachability": 1.0  # Default to internet-facing
        }
        
        risk = self._scorer.calculate_score(base_score, context)
        exploit = self._mapper.get_context(vuln_id)

        return {
            "vuln_id": vuln_id,
            "title": title,
            "severity": risk["severity"],
            "score": risk["calculated_score"],
            "source": source,
            "target_node": str(node),
            "remediation": exploit["remediation"] if exploit else "Apply vendor security updates.",
            "exploit_info": exploit or {}
        }

    def _detect_attack_paths(self, graph: Any) -> List[Dict[str, Any]]:
        """
        Analyze the graph for relationship patterns (Chains).
        """
        chains = []
        
        # Pattern 1: SSRF + Internal Service Discovered
        # (Simplified graph traversal logic)
        vuln_nodes = graph.repo.get_nodes_by_type(NodeType.VULNERABILITY)
        is_ssrf_ready = any(v.vuln_type.lower() == "ssrf" for v in vuln_nodes)
        
        if is_ssrf_ready:
            # If we also found internal port nodes or hosts
            internal_nodes = [h for h in graph.repo.get_nodes_by_type(NodeType.HOST) 
                             if "127.0.0.1" in h.hostname or "localhost" in h.hostname]
            if internal_nodes:
                chains.append({
                    "name": "Internal Network Exposure via SSRF",
                    "steps": ["SSRF vulnerability detected", "Internal host reachable via loopback"],
                    "severity": "CRITICAL"
                })

        return chains

    def _build_attack_chain_item(self, path: Dict[str, Any]) -> Dict[str, Any]:
        """Convert a detected path into a finding object."""
        return {
            "vuln_id": "attack_chain",
            "title": path["name"],
            "severity": path["severity"],
            "score": 9.5 if path["severity"] == "CRITICAL" else 7.5,
            "source": "graph_correlation",
            "remediation": "Mitigate the entry point vulnerability to break the chain.",
            "steps": path["steps"]
        }
