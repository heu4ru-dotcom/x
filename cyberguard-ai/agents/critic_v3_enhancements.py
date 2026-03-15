"""
Enhanced Critic Agent with Contradiction Detection
Version 3 - Integrates advanced_reasoning for chain-of-thought contradiction detection

NEW FEATURES v3:
- Integrated ChainOfThoughtReasoner for structured reasoning about findings
- Added contradiction_detector for identifying conflicts between findings and evidence
- Added adaptive_confidence_scorer for dynamic confidence adjustment
- Added reasoning trace collection for audit and transparency
- Backward compatible with v2 validation logic
"""

import json
import logging
from typing import Dict, List, Optional, Any, Tuple

from core.advanced_reasoning import (
    ChainOfThoughtReasoner,
    ContradictionResolver,
    AdaptiveReasoningEngine,
    ReasoningTrace
)
from agents.critic_v2_base import CriticAgentBase

logger = logging.getLogger(__name__)


class ContradictionDetector:
    """
    Detects contradictions between validated findings and raw evidence.
    Designed to catch false positives and conflicting claims.
    """
    
    def __init__(self):
        """Initialize detector."""
        self.reasoner = ChainOfThoughtReasoner(max_steps=8, verbose=False)
        self.resolver = ContradictionResolver()
    
    def detect_in_findings(
        self,
        findings: List[Dict[str, Any]],
        evidence: str,
        pack_observations: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Detect contradictions in validated findings.
        
        Args:
            findings: List of validated findings
            evidence: Raw evidence context
            pack_observations: Raw observations from evidence pack
            
        Returns:
            Detection results with contradictions identified
        """
        contradictions = []
        confidence_adjustments = {}
        
        # Check 1: Severity vs evidence match
        for finding in findings:
            finding_id = finding.get("id", "unknown")
            severity = finding.get("severity", "unknown")
            evidence_count = len(finding.get("evidence_snippet", "").split("\n"))
            
            # Flag: Critical/High severity with minimal evidence
            if severity in ["critical", "high"] and evidence_count < 2:
                contradictions.append({
                    'finding_id': finding_id,
                    'type': 'SEVERITY_EVIDENCE_MISMATCH',
                    'message': f'{severity.title()} severity but only {evidence_count} evidence lines',
                    'severity': 'medium'
                })
                confidence_adjustments[finding_id] = 0.15  # Downgrade by 15%
        
        # Check 2: Inter-finding conflicts
        for i, finding1 in enumerate(findings):
            for finding2 in findings[i+1:]:
                conflict = self._check_conflict(finding1, finding2)
                if conflict:
                    contradictions.append(conflict)
        
        # Check 3: Evidence consistency
        for finding in findings:
            inconsistency = self._check_evidence_consistency(finding, pack_observations)
            if inconsistency:
                contradictions.append(inconsistency)
                confidence_adjustments[finding.get("id")] = 0.10
        
        return {
            'contradictions': contradictions,
            'count': len(contradictions),
            'confidence_adjustments': confidence_adjustments,
            'has_critical_contradictions': any(
                c.get('severity') == 'critical' for c in contradictions
            ),
        }
    
    def _check_conflict(self, f1: Dict[str, Any], f2: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Check if two findings conflict with each other."""
        f1_id = f1.get("id", "")
        f2_id = f2.get("id", "")
        f1_title = f1.get("title", "").lower()
        f2_title = f2.get("title", "").lower()
        f1_status = f1.get("status", "").lower()
        f2_status = f2.get("status", "").lower()
        
        # Conflicting statuses for same target
        conflicting_pairs = [
            ("vulnerable", "not vulnerable"),
            ("enabled", "disabled"),
            ("patched", "unpatched"),
            ("confirmed", "false positive")
        ]
        
        for status1, status2 in conflicting_pairs:
            if (status1 in f1_status and status2 in f2_status) or \
               (status2 in f1_status and status1 in f2_status):
                if f1_title.split()[0] == f2_title.split()[0]:  # Same vulnerability type
                    return {
                        'finding_id_1': f1_id,
                        'finding_id_2': f2_id,
                        'type': 'CONFLICTING_STATUS',
                        'message': f'Conflicting status: {f1_status} vs {f2_status}',
                        'severity': 'high'
                    }
        
        return None
    
    def _check_evidence_consistency(
        self,
        finding: Dict[str, Any],
        observations: List[Dict[str, Any]]
    ) -> Optional[Dict[str, Any]]:
        """Check if finding evidence is consistent with raw observations."""
        snippet = finding.get("evidence_snippet", "")
        raw_ref = finding.get("raw_ref", {})
        
        if not raw_ref:
            return None
        
        # Check if evidence still exists in observations
        obs_found = False
        for obs in observations:
            if obs.get("id") == raw_ref.get("observation_id"):
                obs_found = True
                break
        
        if not obs_found:
            return {
                'finding_id': finding.get("id"),
                'type': 'EVIDENCE_NOT_FOUND',
                'message': 'Evidence observation no longer exists in pack',
                'severity': 'critical'
            }
        
        return None


class AdaptiveConfidenceScorer:
    """
    Adjusts finding confidence based on reasoning trace and contradictions.
    """
    
    def __init__(self):
        """Initialize scorer."""
        self.reasoning_engine = AdaptiveReasoningEngine()
    
    def score_finding(
        self,
        finding: Dict[str, Any],
        evidence: List[str],
        contradictions: List[Dict[str, Any]]
    ) -> Tuple[float, Dict[str, Any]]:
        """
        Score a finding's confidence with adaptive adjustment.
        
        Args:
            finding: The finding to score
            evidence: Supporting evidence
            contradictions: Detected contradictions
            
        Returns:
            (adjusted_confidence, scoring_details)
        """
        # Base confidence
        base_confidence = float(finding.get('confidence_label', 'high').lower() == 'high')
        if finding.get('confidence_label', '').lower() == 'medium':
            base_confidence = 0.65
        elif finding.get('confidence_label', '').lower() == 'low':
            base_confidence = 0.35
        
        # Evidence boost
        evidence_boost = min(len(evidence) * 0.1, 0.2)
        
        # Contradiction penalty
        contradiction_penalty = len(contradictions) * 0.15
        
        # Adjusted confidence
        adjusted = max(0.1, min(1.0, base_confidence + evidence_boost - contradiction_penalty))
        
        details = {
            'base_confidence': base_confidence,
            'evidence_boost': evidence_boost,
            'contradiction_penalty': contradiction_penalty,
            'adjusted_confidence': adjusted,
        }
        
        return adjusted, details


class CriticAgentV3(CriticAgentBase):
    """
    Enhanced Critic Agent with contradiction detection and adaptive confidence.
    Extends CriticAgentV2 with Phase 2 advanced reasoning capabilities.
    """
    
    def __init__(self, model_loader, latent_steps: int = 40):
        """Initialize v3 critic agent."""
        super().__init__(model_loader=model_loader, latent_steps=latent_steps)
        self.contradiction_detector = ContradictionDetector()
        self.confidence_scorer = AdaptiveConfidenceScorer()
        self.reasoning_traces: Dict[str, ReasoningTrace] = {}
    
    def generate_latent_thoughts_v3(
        self,
        task: str,
        previous_memory=None,
        iteration: int = 0,
        enable_cot: bool = True,
        enable_contradiction_detection: bool = True,
    ) -> str:
        """
        Enhanced latent thought generation with advanced reasoning.
        
        Args:
            task: Security assessment task
            previous_memory: Previous agent memory
            iteration: Current iteration
            enable_cot: Enable chain-of-thought reasoning
            enable_contradiction_detection: Enable contradiction detection
            
        Returns:
            Enhanced narrative with reasoning traces
        """
        # First: Run original v2 validation
        base_narrative = super().generate_latent_thoughts(task, previous_memory, iteration)
        
        if not enable_cot and not enable_contradiction_detection:
            return base_narrative
        
        # Parse findings from base narrative
        findings = self._extract_findings_from_narrative(base_narrative)
        evidence = previous_memory.input_context if previous_memory else ""
        observations = self._get_pack_observations(previous_memory)
        
        # Step 1: Chain-of-thought reasoning about findings
        if enable_cot:
            cot_results = self._perform_cot_reasoning(task, findings, evidence)
            base_narrative += f"\n\n[CHAIN_OF_THOUGHT_ANALYSIS]\n{cot_results}\n[/CHAIN_OF_THOUGHT_ANALYSIS]"
        
        # Step 2: Contradiction detection
        if enable_contradiction_detection:
            contradiction_results = self.contradiction_detector.detect_in_findings(
                findings, evidence, observations
            )
            
            # Adjust confidence for findings with contradictions
            for finding in findings:
                finding_id = finding.get("id")
                if finding_id in contradiction_results.get('confidence_adjustments', {}):
                    penalty = contradiction_results['confidence_adjustments'][finding_id]
                    current_conf = float(finding.get('confidence_score', 0.8))
                    finding['confidence_score'] = max(0.1, current_conf - penalty)
                    finding['adjusted_by_contradiction_detection'] = True
            
            # Append contradiction report
            report = self._format_contradiction_report(contradiction_results)
            base_narrative += f"\n\n[CONTRADICTION_DETECTION_REPORT]\n{report}\n[/CONTRADICTION_DETECTION_REPORT]"
        
        return base_narrative
    
    def _perform_cot_reasoning(
        self,
        task: str,
        findings: List[Dict[str, Any]],
        evidence: str
    ) -> str:
        """Perform chain-of-thought reasoning about findings."""
        context = {
            'initial_hypothesis': f'Evaluate findings for {task}',
            'evidence': evidence.split('\n')[:5],  # Top 5 lines
            'expected_evidence_count': len(findings),
            'confidence_threshold': 0.75,
            'severity': max([f.get('severity', 'unknown') for f in findings]) if findings else 'unknown',
        }
        
        # Determine task complexity
        complexity = min(1.0, len(findings) / 10.0)
        
        # Perform adaptive reasoning
        reasoning_results = self.confidence_scorer.reasoning_engine.perform_reasoning(
            task=task,
            context=context,
            complexity=complexity
        )
        
        # Store trace for audit
        self.reasoning_traces[task] = reasoning_results['trace']
        
        # Format output
        trace_dict = reasoning_results['trace']
        output_lines = [
            f"Adaptive Steps Computed: {reasoning_results['adaptive_steps']}",
            f"Total Reasoning Steps: {trace_dict.get('total_steps', 0)}",
            f"Final Conclusion: {trace_dict.get('final_conclusion', 'N/A')}",
            f"Reasoning Quality (confidence): {reasoning_results['reasoning_quality']:.1%}",
        ]
        
        if reasoning_results['contradictions_found']:
            output_lines.append(f"Status: Contradictions detected and resolved")
            output_lines.append(f"Resolution: {trace_dict.get('resolution', 'N/A')}")
        
        return "\n".join(output_lines)
    
    def _format_contradiction_report(self, results: Dict[str, Any]) -> str:
        """Format contradiction detection results."""
        lines = [
            f"Total Contradictions Found: {results['count']}",
            f"Has Critical Contradictions: {results['has_critical_contradictions']}",
            ""
        ]
        
        for i, contradiction in enumerate(results['contradictions'], 1):
            lines.append(f"Contradiction {i}:")
            lines.append(f"  Type: {contradiction['type']}")
            lines.append(f"  Message: {contradiction['message']}")
            lines.append(f"  Severity: {contradiction['severity']}")
        
        return "\n".join(lines)
    
    def _extract_findings_from_narrative(self, narrative: str) -> List[Dict[str, Any]]:
        """Extract findings from narrative JSON."""
        try:
            if "[FINDINGS_JSON]" in narrative and "[/FINDINGS_JSON]" in narrative:
                json_str = narrative.split("[FINDINGS_JSON]")[1].split("[/FINDINGS_JSON]")[0]
                data = json.loads(json_str)
                return data.get('claims', [])
        except Exception as e:
            logger.warning(f"Failed to extract findings from narrative: {e}")
        return []
    
    def _get_pack_observations(self, memory) -> List[Dict[str, Any]]:
        """Get raw observations from evidence pack."""
        if not memory or not hasattr(memory, 'pack_path'):
            return []
        
        try:
            from core.evidence_collector import EvidenceCollector
            collector = EvidenceCollector(target=getattr(self, 'target', 'unknown'))
            collector.pack_path = memory.pack_path
            return collector.load_observations()
        except Exception as e:
            logger.warning(f"Failed to load pack observations: {e}")
        return []


# Backward compatibility: Override base method for v3 enhancements
def enhance_critic_with_v3(critic_instance):
    """
    Enhance an existing CriticAgent instance with v3 capabilities.
    Can be called on existing agents for backward compatibility.
    """
    if not hasattr(critic_instance, 'contradiction_detector'):
        critic_instance.contradiction_detector = ContradictionDetector()
        critic_instance.confidence_scorer = AdaptiveConfidenceScorer()
        critic_instance.reasoning_traces = {}
    
    return critic_instance


def create_critic(model_loader) -> CriticAgentV3:
    """Factory function for CriticAgentV3."""
    return CriticAgentV3(model_loader)
