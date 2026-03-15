"""
Scanner Agent V2 - Enhanced with Active Learning and COT Reasoning

CHANGELOG v4 (Phase 4 - Active Learning):
- Integrated: AdaptiveReasoningEngine for intelligent step computation
- Integrated: Chain-of-Thought reasoning for finding validation
- Implemented: Active learning feedback loop
- Implemented: Evidence complexity analysis
- Implemented: Adaptive step computation based on evidence
- Implemented: Confidence scoring for findings
- Implemented: Learning state tracking
- Added: COT reasoning traces to scanner output
- Backward compatible with ScannerAgent (extends it)
"""

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from datetime import datetime

from agents.scanner import ScannerAgent
from core.advanced_reasoning import (
    AdaptiveReasoningEngine,
    ChainOfThoughtReasoner,
)
from core.cache_manager import CacheManager

logger = logging.getLogger(__name__)


# ============================================================================
# Learning State & Feedback
# ============================================================================

@dataclass
class LearningState:
    """Track active learning progress."""
    evidence_seen: int = 0
    findings_verified: int = 0
    false_positives: int = 0
    confidence_mean: float = 0.0
    confidence_std: float = 0.0
    reasoning_traces: List[str] = field(default_factory=list)
    last_update: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            'evidence_seen': self.evidence_seen,
            'findings_verified': self.findings_verified,
            'false_positives': self.false_positives,
            'confidence_mean': round(self.confidence_mean, 3),
            'confidence_std': round(self.confidence_std, 3),
            'reasoning_traces': len(self.reasoning_traces),
            'last_update': self.last_update,
        }


@dataclass
class ScanFeedback:
    """Feedback from finding verification."""
    finding_id: str
    verified: bool
    confidence_before: float
    confidence_after: float
    reasoning_steps: int
    cot_trace: str
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())


@dataclass
class ScanMetrics:
    """Metrics for scanner execution."""
    evidence_lines: int = 0
    evidence_complexity: float = 0.0  # 0-10 scale
    tool_count: int = 0
    finding_count: int = 0
    findings_verified: int = 0
    verification_accuracy: float = 0.0
    adaptive_steps: int = 0
    reasoning_time_ms: float = 0.0
    total_time_ms: float = 0.0
    cache_hits: int = 0
    cache_misses: int = 0
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            'evidence_lines': self.evidence_lines,
            'evidence_complexity': round(self.evidence_complexity, 2),
            'tool_count': self.tool_count,
            'finding_count': self.finding_count,
            'findings_verified': self.findings_verified,
            'verification_accuracy': round(self.verification_accuracy, 3),
            'adaptive_steps': self.adaptive_steps,
            'reasoning_time_ms': round(self.reasoning_time_ms, 1),
            'total_time_ms': round(self.total_time_ms, 1),
            'cache_hits': self.cache_hits,
            'cache_misses': self.cache_misses,
        }


# ============================================================================
# Evidence Complexity Analyzer
# ============================================================================

class EvidenceComplexityAnalyzer:
    """Analyze evidence to compute complexity metrics."""
    
    def __init__(self):
        self.line_weight = 0.3
        self.tool_weight = 0.4
        self.finding_weight = 0.3
    
    def analyze(self, evidence: str) -> Dict[str, Any]:
        """
        Analyze evidence complexity.
        
        Returns:
            Dict with:
            - complexity: 0-10 scale
            - line_count: Total lines
            - tool_count: Unique tools
            - finding_density: Findings per 100 lines
        """
        lines = evidence.strip().split('\n')
        line_count = len(lines)
        
        # Detect tool markers
        tool_markers = {
            '[EXECUTE]': False,
            'nmap': False,
            'nikto': False,
            'sqlmap': False,
            'dirb': False,
            '[RAW_FILE': False,
        }
        
        for line in lines:
            for marker in tool_markers:
                if marker in line.lower():
                    tool_markers[marker] = True
        
        tool_count = sum(tool_markers.values())
        
        # Detect finding markers
        finding_count = 0
        for line in lines:
            if any(marker in line for marker in [
                'CRITICAL', 'HIGH', 'MEDIUM', 'LOW',
                'vulnerability', 'exposed', 'misconfiguration'
            ]):
                finding_count += 1
        
        # Compute complexity
        line_normalized = min(line_count / 1000.0, 10.0)
        tool_normalized = min(tool_count / 5.0 * 10.0, 10.0)
        finding_density = (finding_count / max(line_count, 1)) * 100
        finding_normalized = min(finding_density / 5.0, 10.0)
        
        complexity = (
            self.line_weight * line_normalized +
            self.tool_weight * tool_normalized +
            self.finding_weight * finding_normalized
        )
        
        return {
            'complexity': min(complexity, 10.0),
            'line_count': line_count,
            'tool_count': tool_count,
            'finding_density': round(finding_density, 2),
        }


# ============================================================================
# ScannerAgentV2 - Enhanced Scanner with Active Learning
# ============================================================================

class ScannerAgentV2(ScannerAgent):
    """
    Enhanced Scanner Agent with:
    - Adaptive reasoning engine integration
    - Chain-of-thought reasoning for validation
    - Active learning feedback loop
    - Evidence complexity analysis
    - Confidence scoring
    """
    
    def __init__(self, model_loader, latent_steps: int = 40, budget=None):
        """Initialize Scanner V2 with learning capabilities."""
        logger.info("[SCANNER_V2_INIT] Starting ScannerAgentV2")
        super().__init__(model_loader=model_loader, latent_steps=latent_steps, budget=budget)
        
        # Learning components
        self.reasoning_engine = AdaptiveReasoningEngine()
        self.cot_reasoner = ChainOfThoughtReasoner(max_steps=8, verbose=False)
        self.complexity_analyzer = EvidenceComplexityAnalyzer()
        self.cache_manager = CacheManager()
        
        # Learning state
        self.learning_state = LearningState()
        self.scan_feedback_history: List[ScanFeedback] = []
        self.current_metrics = ScanMetrics()
        
        logger.info("[SCANNER_V2_INIT] AdaptiveReasoningEngine and COT integrated")
    
    # ========================================================================
    # Evidence Analysis
    # ========================================================================
    
    def _analyze_evidence_complexity(self, evidence: str) -> Dict[str, Any]:
        """
        Analyze evidence to determine reasoning complexity.
        
        Args:
            evidence: Raw evidence text
            
        Returns:
            Complexity metrics
        """
        complexity_info = self.complexity_analyzer.analyze(evidence)
        
        logger.info(
            f"[COMPLEXITY_ANALYSIS] "
            f"complexity={complexity_info['complexity']:.1f}/10, "
            f"lines={complexity_info['line_count']}, "
            f"tools={complexity_info['tool_count']}"
        )
        
        return complexity_info
    
    async def _compute_adaptive_steps(self, complexity: Dict[str, Any]) -> int:
        """
        Compute adaptive reasoning steps based on complexity.
        
        Args:
            complexity: Complexity metrics from _analyze_evidence_complexity
            
        Returns:
            Number of reasoning steps (8-32)
        """
        # Get recommendation from AdaptiveReasoningEngine
        complexity_normalized = min(complexity['complexity'] / 10.0, 1.0)
        
        steps_recommendation = self.reasoning_engine.compute_adaptive_steps(
            task_complexity=complexity_normalized,
            evidence_count=complexity['line_count'],
            base_steps=16,  # Scanner baseline: 16 steps
        )
        
        # Clamp to reasonable range for scanner
        steps = max(8, min(32, steps_recommendation))
        
        logger.info(
            f"[ADAPTIVE_STEPS] Computed: {steps} steps "
            f"(complexity={complexity['complexity']:.1f}/10)"
        )
        
        self.current_metrics.adaptive_steps = steps
        return steps
    
    # ========================================================================
    # COT-based Finding Validation
    # ========================================================================
    
    async def _validate_finding_with_cot(
        self,
        finding: Dict[str, Any],
        evidence: str,
        steps: int,
    ) -> Dict[str, Any]:
        """
        Validate finding using chain-of-thought reasoning.
        
        Args:
            finding: Finding to validate
            evidence: Full evidence context
            steps: Number of reasoning steps
            
        Returns:
            Enhanced finding with:
            - confidence_score: 0-1
            - reasoning_trace: COT steps
            - verified: Boolean
        """
        # Prepare reasoning input
        finding_context = (
            f"Finding: {finding.get('title', 'Unknown')}\n"
            f"Severity: {finding.get('severity', 'Unknown')}\n"
            f"Description: {finding.get('description', '')}"
        )
        
        # Run COT reasoning
        reasoning_result = await self.cot_reasoner.reason(
            initial_hypothesis=finding_context,
            context=evidence,
            max_steps=steps,
        )
        
        # Extract confidence from COT trace
        trace = reasoning_result.get('trace', [])
        confidence_scores = [
            step.get('confidence', 0.5) 
            for step in trace 
            if 'confidence' in step
        ]
        
        confidence = (
            sum(confidence_scores) / len(confidence_scores)
            if confidence_scores
            else 0.5
        )
        
        # Determine if verified (confidence > 0.7)
        verified = confidence > 0.7
        
        logger.info(
            f"[COT_VALIDATION] Finding: {finding.get('title', 'Unknown')[:50]}, "
            f"Confidence: {confidence:.2f}, Verified: {verified}"
        )
        
        # Enhance finding
        finding['confidence_score'] = round(confidence, 3)
        finding['reasoning_trace'] = trace
        finding['verified'] = verified
        finding['reasoning_steps'] = len(trace)
        
        return finding
    
    # ========================================================================
    # Active Learning Loop
    # ========================================================================
    
    def _record_finding_feedback(
        self,
        finding: Dict[str, Any],
        verified: bool,
        confidence_before: float = 0.5,
    ) -> None:
        """
        Record feedback about a finding for learning.
        
        Args:
            finding: Finding with verification result
            verified: Whether finding was verified as true positive
            confidence_before: Confidence before this round
        """
        confidence_after = finding.get('confidence_score', 0.5)
        
        feedback = ScanFeedback(
            finding_id=finding.get('id', 'unknown'),
            verified=verified,
            confidence_before=confidence_before,
            confidence_after=confidence_after,
            reasoning_steps=finding.get('reasoning_steps', 0),
            cot_trace=json.dumps(finding.get('reasoning_trace', []))[:500],
        )
        
        self.scan_feedback_history.append(feedback)
        
        # Update learning state
        self.learning_state.findings_verified += 1
        if not verified:
            self.learning_state.false_positives += 1
        
        logger.info(
            f"[LEARNING_FEEDBACK] "
            f"Verified: {verified}, "
            f"Confidence: {confidence_before:.2f} → {confidence_after:.2f}"
        )
    
    async def _update_learning_state(self) -> None:
        """Update learning state based on feedback history."""
        if not self.scan_feedback_history:
            return
        
        # Compute statistics
        verified_count = sum(
            1 for f in self.scan_feedback_history if f.verified
        )
        false_positive_count = len(self.scan_feedback_history) - verified_count
        
        confidences = [f.confidence_after for f in self.scan_feedback_history]
        mean_conf = sum(confidences) / len(confidences) if confidences else 0.0
        
        # Compute std dev
        if len(confidences) > 1:
            variance = sum((c - mean_conf) ** 2 for c in confidences) / len(confidences)
            std_dev = variance ** 0.5
        else:
            std_dev = 0.0
        
        self.learning_state.findings_verified = verified_count
        self.learning_state.false_positives = false_positive_count
        self.learning_state.confidence_mean = round(mean_conf, 3)
        self.learning_state.confidence_std = round(std_dev, 3)
        self.learning_state.last_update = datetime.utcnow().isoformat()
        
        logger.info(
            f"[LEARNING_STATE_UPDATE] "
            f"Verified: {verified_count}, "
            f"False Positives: {false_positive_count}, "
            f"Mean Confidence: {mean_conf:.3f} ± {std_dev:.3f}"
        )
    
    # ========================================================================
    # Enhanced Think Method
    # ========================================================================
    
    async def think_with_reasoning(
        self,
        task: str,
        evidence: Optional[str] = None,
        memory=None,
    ) -> Dict[str, Any]:
        """
        Enhanced think() with COT reasoning and active learning.
        
        Args:
            task: Scanner task/target
            evidence: Raw evidence (optional)
            memory: Working memory from planner
            
        Returns:
            Results with:
            - findings: List of findings with confidence
            - metrics: Performance metrics
            - learning_state: Current learning progress
            - reasoning_traces: COT traces
        """
        start_time = time.time()
        logger.info("[SCANNER_V2_THINK] Starting enhanced thinking...")
        
        # Call original think() method
        results = self.think(task, memory)
        
        # If we have evidence, analyze and enhance
        if evidence:
            # Analyze complexity
            complexity = self._analyze_evidence_complexity(evidence)
            self.current_metrics.evidence_lines = complexity['line_count']
            self.current_metrics.evidence_complexity = complexity['complexity']
            self.current_metrics.tool_count = complexity['tool_count']
            
            # Compute adaptive steps
            steps = await self._compute_adaptive_steps(complexity)
            
            # Get findings from results
            findings = results.get('findings', [])
            self.current_metrics.finding_count = len(findings)
            
            # Validate each finding with COT
            validated_findings = []
            reasoning_start = time.time()
            
            for finding in findings:
                validated = await self._validate_finding_with_cot(
                    finding=finding,
                    evidence=evidence,
                    steps=steps,
                )
                validated_findings.append(validated)
                
                # Record feedback
                self._record_finding_feedback(
                    finding=validated,
                    verified=validated.get('verified', False),
                    confidence_before=0.5,
                )
            
            reasoning_time = time.time() - reasoning_start
            
            # Update metrics
            self.current_metrics.findings_verified = sum(
                1 for f in validated_findings if f.get('verified', False)
            )
            self.current_metrics.verification_accuracy = (
                self.current_metrics.findings_verified / max(len(findings), 1)
            )
            self.current_metrics.reasoning_time_ms = reasoning_time * 1000
            
            # Update learning state
            await self._update_learning_state()
            
            # Replace findings with validated ones
            results['findings'] = validated_findings
        
        # Add metrics and learning state
        total_time = time.time() - start_time
        self.current_metrics.total_time_ms = total_time * 1000
        
        results['metrics'] = self.current_metrics.to_dict()
        results['learning_state'] = self.learning_state.to_dict()
        results['reasoning_enabled'] = True
        
        logger.info(
            f"[SCANNER_V2_THINK_COMPLETE] "
            f"Time: {total_time:.2f}s, "
            f"Findings: {self.current_metrics.finding_count}, "
            f"Verified: {self.current_metrics.findings_verified}, "
            f"Accuracy: {self.current_metrics.verification_accuracy:.1%}"
        )
        
        return results
    
    # ========================================================================
    # Recommendation Engine
    # ========================================================================
    
    async def recommend_next_strategy(self) -> Dict[str, Any]:
        """
        Recommend next scanning strategy based on learning.
        
        Returns:
            Recommendations including:
            - focus_areas: Areas needing more investigation
            - preferred_tools: Tools that worked best
            - reasoning_level: Suggested reasoning complexity
        """
        if len(self.scan_feedback_history) < 3:
            return {
                'status': 'insufficient_data',
                'message': 'Need at least 3 feedback rounds'
            }
        
        # Analyze patterns
        verified_findings = [
            f for f in self.scan_feedback_history if f.verified
        ]
        false_positives = [
            f for f in self.scan_feedback_history if not f.verified
        ]
        
        recommendations = {
            'verification_rate': len(verified_findings) / len(self.scan_feedback_history),
            'false_positive_rate': len(false_positives) / len(self.scan_feedback_history),
            'focus_areas': [],
            'preferred_tools': [],
            'reasoning_level': 'medium',
        }
        
        # Recommend reasoning level based on accuracy
        if recommendations['verification_rate'] > 0.9:
            recommendations['reasoning_level'] = 'low'  # High confidence, less reasoning
        elif recommendations['verification_rate'] < 0.7:
            recommendations['reasoning_level'] = 'high'  # Low confidence, more reasoning
        
        logger.info(
            f"[STRATEGY_RECOMMENDATION] "
            f"Verification rate: {recommendations['verification_rate']:.1%}, "
            f"Recommended level: {recommendations['reasoning_level']}"
        )
        
        return recommendations


# ============================================================================
# Helper Functions
# ============================================================================

def create_scanner_v2(model_loader, latent_steps: int = 40, budget=None) -> ScannerAgentV2:
    """Factory function for ScannerAgentV2."""
    return ScannerAgentV2(
        model_loader=model_loader,
        latent_steps=latent_steps,
        budget=budget,
    )
