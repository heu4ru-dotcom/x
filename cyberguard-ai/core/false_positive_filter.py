"""
FalsePositiveFilter — Reduces findings noise using historical validation data.

Applies confidence weights and filtering rules derived from 
the LessonRepository to prevent known "ghost" vulnerabilities 
from reaching the final report.
"""

import logging
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)

class FalsePositiveFilter:
    """
    Logic for weighting and filtering findings based on learned history.
    """

    def __init__(self, repository: Any):
        self._repo = repository

    def filter_findings(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Apply confidence weights and filter low-confidence findings.
        """
        lessons = self._repo.get_all_lessons()
        patterns = lessons.get("patterns", {})
        
        filtered = []
        for f in findings:
            weight = 1.0
            vuln_type = f.get("type", "unknown")
            tech = f.get("technology", "generic")
            context_key = f"{tech}:{vuln_type}"
            
            # 1. Check for historical false positive patterns
            historical_lessons = patterns.get(context_key, [])
            for lesson in historical_lessons:
                if "High false positive rate" in lesson.get("insight", ""):
                    weight -= 0.4
                    logger.debug(f"Reducing confidence for {vuln_type} on {tech} due to history.")

            # 2. Check for unreliable indicators
            # (In a real implementation, we would check the 'evidence' string)
            
            # 3. Decision
            f["confidence_weight"] = round(weight, 2)
            if weight >= 0.5:
                filtered.append(f)
            else:
                logger.info(f"Filtered out high-confidence false positive candidate: {vuln_type} at {f.get('url')}")
                
        return filtered

    def get_confidence_metadata(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """Provide detailed reasoning for the assigned confidence weight."""
        return {
            "source": "FalsePositiveFilter",
            "historical_correlation": finding.get("confidence_weight", 1.0) >= 0.8,
            "weight": finding.get("confidence_weight", 1.0)
        }
