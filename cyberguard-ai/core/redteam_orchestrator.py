"""
RedTeamOrchestrator — Central orchestration for autonomous red teaming.

Coordinates multi-stage attack simulations by combining path analysis, 
escalation logic, and lateral movement discovery.
"""

import logging
from typing import List, Dict, Any, Optional

from core.attack_chain_engine import AttackChainEngine
from core.privilege_escalation_engine import PrivilegeEscalationEngine
from core.lateral_movement_engine import LateralMovementEngine

logger = logging.getLogger(__name__)

class RedTeamOrchestrator:
    """
    Orchestrates the autonomous red team mission.
    """

    def __init__(self, ctx: Any):
        self._ctx = ctx
        self._graph = getattr(ctx, "attack_graph", None)
        
        # Initialize sub-engines
        self._chain_engine = AttackChainEngine(self._graph)
        self._escalation_engine = PrivilegeEscalationEngine(self._graph)
        self._lateral_engine = LateralMovementEngine(self._graph)

    async def execute_mission(self) -> List[Dict[str, Any]]:
        """
        Run the full autonomous red team logic.
        
        Returns a list of 'ExploitationPath' objects.
        """
        if not self._graph:
            logger.warning("RedTeamOrchestrator requires AttackSurfaceGraph.")
            return []

        mission_results = []

        # 1. Step: Analyze potential attack chains
        chains = self._chain_engine.detect_chains()
        for chain in chains:
            mission_results.append({
                "category": "Attack Chain",
                "name": chain.name,
                "data": chain.to_dict(),
                "orchestrator_notes": "Detected via graph relationship analysis."
            })

        # 2. Step: Analyze privilege escalation potential
        escalations = self._escalation_engine.analyze_escalation_paths()
        for esc in escalations:
            mission_results.append({
                "category": "Privilege Escalation",
                "name": esc["type"],
                "data": esc,
                "orchestrator_notes": "Triggered by sensitive parameter/route patterns."
            })

        # 3. Step: Discover lateral movement opportunities
        pivots = self._lateral_engine.detect_pivots()
        for pivot in pivots:
            mission_results.append({
                "category": "Lateral Movement",
                "name": pivot["type"],
                "data": pivot,
                "orchestrator_notes": "Derived from cross-service or SSRF signals."
            })

        logger.info(f"Red Team mission complete: {len(mission_results)} paths identified.")
        return mission_results

    def get_summary(self) -> Dict[str, Any]:
        """Provide a summary for telemetry and reporting."""
        return {
            "status": "COMPLETED",
            "findings_count": 0, # To be populated by execute_mission
            "engines_ready": ["Chain", "Escalation", "Lateral"]
        }
