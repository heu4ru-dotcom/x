"""
LearningEngine — Analyser for generating security lessons from scan outcomes.

Captures knowledge from successful attacks, false positives, 
and validator feedback to improve future AI reasoning.
"""

import logging
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)

class LearningEngine:
    """
    Core engine for converting scan results into actionable intelligence.
    """

    def __init__(self, repository: Any):
        self._repo = repository

    def ingest_scan_outcome(self, ctx: Any, final_result: Dict[str, Any]):
        """
        Analyze the full scan outcome and update the lesson repository.
        """
        logger.info("Starting post-scan learning analysis")
        
        # 1. Analyze successful vulnerabilities
        for finding in ctx.all_claims:
            if finding.get("confidence") == "high":
                self._learn_from_success(finding)

        # 2. Analyze false positives (rejected by validator or critic)
        # This assumes we have records of what was rejected in RT5 or by agents
        rejected = getattr(ctx, "rejected_findings", [])
        for rej in rejected:
            self._learn_from_failure(rej)

        self._repo.save_lessons()

    def _learn_from_success(self, finding: Dict[str, Any]):
        """Record patterns associated with confirmed vulnerabilities."""
        vuln_type = finding.get("type", "unknown")
        context_key = f"{finding.get('technology', 'generic')}:{vuln_type}"
        
        lesson = {
            "insight": f"High success rate for {vuln_type} on this tech stack.",
            "indicator": finding.get("evidence", ""),
            "recommendation": "Increase priority for similar endpoints in future scans."
        }
        
        self._repo.add_lesson("patterns", context_key, lesson)

    def _learn_from_failure(self, rejected_finding: Dict[str, Any]):
        """Record ineffective payloads or misleading indicators."""
        vuln_type = rejected_finding.get("type", "unknown")
        payload = rejected_finding.get("payload", "")
        
        if payload:
            self._repo.add_lesson("ineffective_payloads", vuln_type, {
                "payload": payload,
                "reason": rejected_finding.get("rejection_reason", "False Positive")
            })
            
        context_key = f"{rejected_finding.get('technology', 'generic')}:{vuln_type}"
        self._repo.add_lesson("patterns", context_key, {
            "insight": "High false positive rate for this pattern.",
            "recommendation": "Apply stricter validation heuristics."
        })
