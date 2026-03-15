"""
StrategyOptimizer — Adaptive attack planning based on historical lessons.

Adjusts attack priority, payload selection, and exploration depth 
by referencing the LessonRepository.
"""

import logging
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)

class StrategyOptimizer:
    """
    Optimizes attack strategies using learned intelligence.
    """

    def __init__(self, repository: Any):
        self._repo = repository

    def optimize_attack_plan(self, target_nodes: List[Any], current_phase: str) -> List[Any]:
        """
        Re-prioritize target nodes based on historical success/failure.
        """
        lessons = self._repo.get_all_lessons()
        patterns = lessons.get("patterns", {})
        
        optimized_targets = []
        for node in target_nodes:
            # Calculate weight for this node
            weight = 1.0
            
            # Example: Identify tech stack and adjust based on patterns
            tech = getattr(node, "technology", "generic")
            vuln_class = "sqli" if "api" in str(node).lower() else "generic" # Simplified
            
            context_key = f"{tech}:{vuln_class}"
            historical_lessons = patterns.get(context_key, [])
            
            for lesson in historical_lessons:
                if "High success rate" in lesson.get("insight", ""):
                    weight += 0.5
                if "High false positive rate" in lesson.get("insight", ""):
                    weight -= 0.3
            
            optimized_targets.append((node, weight))

        # Sort by weight descending
        optimized_targets.sort(key=lambda x: x[1], reverse=True)
        return [t[0] for t in optimized_targets]

    def filter_payloads(self, vuln_type: str, payloads: List[str]) -> List[str]:
        """
        Remove payloads known to be ineffective for this vulnerability type.
        """
        ineffective = self._repo.get_lessons("ineffective_payloads", vuln_type)
        ineffective_strings = [i.get("payload") for i in ineffective]
        
        return [p for p in payloads if p not in ineffective_strings]
