"""
RiskScorer — Composite risk assessment and severity categorization.

Calculates final scores for vulnerabilities based on:
  - Base CVSS score
  - Exploitability (PoC available? Complexity?)
  - Exposure (Is the service internet-facing? In a graph path?)
  - Authentication (Is auth required to trigger?)
  - Impact (C/I/A)
"""

from typing import Dict, Any, List

class RiskScorer:
    """
    Scoring engine for vulnerability prioritization.
    """

    def __init__(self):
        self.severity_map = {
            "CRITICAL": (9.0, 10.0),
            "HIGH": (7.0, 8.9),
            "MEDIUM": (4.0, 6.9),
            "LOW": (0.1, 3.9),
            "INFO": (0.0, 0.0)
        }

    def calculate_score(self, base_cvss: float, context: Dict[str, Any]) -> Dict[str, Any]:
        """
        Calculate a composite risk score including environmental factors.
        
        Context keys:
          - exploit_available (bool)
          - auth_required (bool)
          - attack_surface_reachability (float 0.0-1.0)
        """
        score = base_cvss
        
        # 1. Exploitability weight
        if context.get("exploit_available", False):
            score = min(10.0, score + 0.5)
            
        # 2. Authentication requirement
        if context.get("auth_required", False):
            score = max(0.0, score - 1.0)
            
        # 3. Accessibility penalty
        reachability = context.get("attack_surface_reachability", 1.0)
        if reachability < 0.5:
            score = max(0.0, score - 2.0)

        # Categorize
        severity = "INFO"
        for label, (low, high) in self.severity_map.items():
            if low <= score <= high:
                severity = label
                break
        
        return {
            "calculated_score": round(score, 1),
            "severity": severity,
            "vectors": {
                "base": base_cvss,
                "reachability": reachability,
                "auth_factor": -1.0 if context.get("auth_required") else 0.0
            }
        }

    def get_category(self, score: float) -> str:
        for label, (low, high) in self.severity_map.items():
            if low <= score <= high:
                return label
        return "INFO"
