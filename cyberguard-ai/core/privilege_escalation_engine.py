"""
PrivilegeEscalationEngine — Detects horizontal and vertical escalation paths.

Identifies vulnerabilities (IDOR, role leakage, weak auth) that allow
an attacker to gain unauthorized access to administrative or other users' data.
"""

import logging
from typing import List, Dict, Any, Optional
from core.graph_entities import NodeType

logger = logging.getLogger(__name__)

class PrivilegeEscalationEngine:
    """
    Simulates and detects escalation scenarios.
    """

    def __init__(self, graph: Any):
        self._graph = graph

    def analyze_escalation_paths(self) -> List[Dict[str, Any]]:
        """
        Identify nodes in the graph that suggest escalation potential.
        """
        if not self._graph:
            return []

        escalations = []
        
        # 1. Look for IDOR signals (Parameter name indicates ID)
        params = self._graph.repo.get_nodes_by_type(NodeType.PARAMETER)
        idor_indicators = ["id", "user_id", "account_id", "uid", "profile_id"]
        
        for p in params:
            if any(ind in p.param_name.lower() for ind in idor_indicators):
                # If this parameter belongs to an endpoint with high sensitivity
                parent_ep = self._graph.repo.get_parent(p)
                if parent_ep and any(sens in parent_ep.path.lower() for sens in ["admin", "user", "settings", "profile"]):
                    escalations.append({
                        "type": "IDOR / Horizontal Escalation",
                        "potential_target": p.param_name,
                        "location": parent_ep.path,
                        "evidence": f"Sensitive parameter '{p.param_name}' found in authenticated route.",
                        "severity": "HIGH"
                    })

        # 2. Look for role/token leakage in parameters or services
        for p in params:
            if "role" in p.param_name.lower() or "admin" in p.param_name.lower():
                parent_ep = self._graph.repo.get_parent(p)
                escalations.append({
                    "type": "Vertical Escalation / Role Manipulation",
                    "potential_target": p.param_name,
                    "location": parent_ep.path if parent_ep else "unknown",
                    "evidence": f"Parameter '{p.param_name}' may allow direct role modification.",
                    "severity": "CRITICAL"
                })

        return escalations
