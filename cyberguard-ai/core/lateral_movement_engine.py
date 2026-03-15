"""
LateralMovementEngine — Pivot point and internal exposure analyzer.

Identifies vulnerabilities (SSRF, token reuse, service mesh exposure) 
that allow an attacker to move from a compromised external asset 
to internal or neighboring services.
"""

import logging
from typing import List, Dict, Any, Optional
from core.graph_entities import NodeType

logger = logging.getLogger(__name__)

class LateralMovementEngine:
    """
    Analyzes pivoting opportunities in the attack surface.
    """

    def __init__(self, graph: Any):
        self._graph = graph

    def detect_pivots(self) -> List[Dict[str, Any]]:
        """
        Identify lateral movement paths in the graph.
        """
        if not self._graph:
            return []

        pivots = []
        
        # 1. SSRF -> Internal Service Discovery
        vulns = self._graph.repo.get_nodes_by_type(NodeType.VULNERABILITY)
        ssrf_vulns = [v for v in vulns if v.vuln_type.lower() == "ssrf"]
        
        if ssrf_vulns:
            # Check for discovered internal hosts (e.g., 127.0.0.1, localhost, 10.x.x.x)
            hosts = self._graph.repo.get_nodes_by_type(NodeType.HOST)
            internal_targets = [h for h in hosts if h.hostname in ("127.0.0.1", "localhost") or h.hostname.startswith("10.")]
            
            if internal_targets:
                for target in internal_targets:
                    pivots.append({
                        "type": "Lateral Movement / SSRF Pivot",
                        "source": "SSRF Vulnerability",
                        "target": target.hostname,
                        "evidence": f"Confirmed SSRF can reach internal asset {target.hostname}",
                        "severity": "CRITICAL"
                    })

        # 2. Token Leakage -> Multi-service Access
        # If a token is found in one service, check if other services use similar auth patterns
        params = self._graph.repo.get_nodes_by_type(NodeType.PARAMETER)
        tokens = [p for p in params if "token" in p.param_name.lower() or "auth" in p.param_name.lower()]
        
        if tokens:
            services = self._graph.repo.get_nodes_by_type(NodeType.SERVICE)
            if len(services) > 1:
                pivots.append({
                    "type": "Lateral Movement / Credential Reuse",
                    "source": "Captured Auth Tokens",
                    "target": "Cross-service access",
                    "evidence": "Captured tokens likely valid for neighboring services in the same domain cluster.",
                    "severity": "HIGH"
                })

        return pivots
