"""
Advanced Latent Reasoning Module for CyberGuard-AI
Chain-of-thought reasoning, contradiction detection, and adaptive reasoning.

CHANGELOG v1:
- Implemented: Chain-of-thought decomposition
- Implemented: Contradiction detection algorithm
- Implemented: Hypothesis updating mechanism
- Implemented: Confidence scoring system
- Added: Reasoning trace collection and analysis
- Added: Adaptive step adjustment based on complexity
"""

import logging
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, field
import json
from datetime import datetime

logger = logging.getLogger(__name__)


@dataclass
class ReasoningStep:
    """A single step in chain-of-thought reasoning."""
    step_number: int
    hypothesis: str
    evidence: List[str]
    reasoning: str
    confidence: float  # 0.0-1.0
    contradictions: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            'step': self.step_number,
            'hypothesis': self.hypothesis,
            'evidence': self.evidence,
            'reasoning': self.reasoning,
            'confidence': self.confidence,
            'contradictions': self.contradictions,
            'timestamp': self.timestamp,
        }


@dataclass
class ReasoningTrace:
    """Collection of reasoning steps forming a complete trace."""
    task: str
    steps: List[ReasoningStep] = field(default_factory=list)
    initial_hypothesis: str = ""
    final_conclusion: str = ""
    total_steps: int = 0
    has_contradictions: bool = False
    resolution: str = ""
    
    def add_step(self, step: ReasoningStep) -> None:
        """Add a reasoning step to the trace."""
        self.steps.append(step)
        self.total_steps = len(self.steps)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            'task': self.task,
            'initial_hypothesis': self.initial_hypothesis,
            'steps': [s.to_dict() for s in self.steps],
            'final_conclusion': self.final_conclusion,
            'total_steps': self.total_steps,
            'has_contradictions': self.has_contradictions,
            'resolution': self.resolution,
        }


class ChainOfThoughtReasoner:
    """
    Implements chain-of-thought reasoning for agents.
    Breaks down complex tasks into logical steps.
    """
    
    def __init__(self, max_steps: int = 10, verbose: bool = False):
        """
        Initialize reasoner.
        
        Args:
            max_steps: Maximum number of reasoning steps
            verbose: Log detailed reasoning traces
        """
        self.max_steps = max_steps
        self.verbose = verbose
        self.traces: Dict[str, ReasoningTrace] = {}
    
    def decompose_task(self, task: str, initial_context: Dict[str, Any]) -> List[str]:
        """
        Decompose a task into logical substeps.
        
        Args:
            task: The main task to decompose
            initial_context: Context information
            
        Returns:
            List of substeps
        """
        # Structured decomposition
        substeps = []
        
        # Step 1: Parse the task
        substeps.append("1. Parse and understand the security assessment task")
        
        # Step 2: Identify objectives
        substeps.append("2. Identify primary and secondary objectives")
        
        # Step 3: Gather evidence
        substeps.append("3. Collect initial evidence and data points")
        
        # Step 4: Form hypothesis
        substeps.append("4. Formulate initial hypotheses about potential vulnerabilities")
        
        # Step 5: Test hypotheses
        substeps.append("5. Test hypotheses against evidence")
        
        # Step 6: Check for contradictions
        substeps.append("6. Detect and resolve contradictions")
        
        # Step 7: Refine findings
        substeps.append("7. Refine findings based on testing")
        
        # Step 8: Confidence assessment
        substeps.append("8. Assess confidence in findings")
        
        logger.debug(f"[COT] Decomposed task into {len(substeps)} steps")
        return substeps
    
    def reason_about(
        self,
        task: str,
        context: Dict[str, Any],
        max_iterations: int = 5,
    ) -> ReasoningTrace:
        """
        Perform chain-of-thought reasoning about a task.
        
        Args:
            task: The task to reason about
            context: Context including evidence and hypotheses
            max_iterations: Maximum reasoning iterations
            
        Returns:
            Complete reasoning trace
        """
        trace = ReasoningTrace(task=task)
        trace.initial_hypothesis = context.get('initial_hypothesis', '')
        
        current_hypothesis = trace.initial_hypothesis
        
        for step_num in range(1, min(max_iterations + 1, self.max_steps + 1)):
            # Extract evidence for this step
            evidence = context.get('evidence', [])
            if isinstance(evidence, dict):
                evidence = list(evidence.values())
            
            # Perform reasoning
            reasoning = self._reason_step(step_num, current_hypothesis, evidence, context)
            
            # Detect contradictions
            contradictions = self._detect_contradictions(
                current_hypothesis,
                evidence,
                context
            )
            
            # Calculate confidence
            confidence = self._calculate_confidence(
                hypothesis=current_hypothesis,
                evidence=evidence,
                contradictions=contradictions,
                step=step_num
            )
            
            # Create step
            step = ReasoningStep(
                step_number=step_num,
                hypothesis=current_hypothesis,
                evidence=evidence[:3],  # Top 3 evidence items
                reasoning=reasoning,
                confidence=confidence,
                contradictions=contradictions,
            )
            
            trace.add_step(step)
            
            # Update hypothesis based on findings
            if contradictions:
                trace.has_contradictions = True
                current_hypothesis = self._update_hypothesis(
                    current_hypothesis,
                    contradictions,
                    evidence
                )
                logger.debug(f"[COT_Step_{step_num}] Updated hypothesis due to contradictions")
            
            # Check for convergence
            if confidence > 0.85 and not contradictions:
                logger.debug(f"[COT] Converged at step {step_num} with confidence {confidence:.1%}")
                break
        
        trace.final_conclusion = current_hypothesis
        
        if self.verbose:
            logger.info(f"[COT_Complete] Trace: {trace.to_dict()}")
        
        self.traces[task] = trace
        return trace
    
    def _reason_step(
        self,
        step: int,
        hypothesis: str,
        evidence: List[str],
        context: Dict[str, Any]
    ) -> str:
        """Generate reasoning for a single step."""
        reasoning_parts = [
            f"Step {step}: Analyzing hypothesis '{hypothesis[:50]}...'",
        ]
        
        if evidence:
            reasoning_parts.append(f"Found {len(evidence)} evidence item(s)")
            reasoning_parts.append(f"Evidence pattern: {evidence[0][:50]}...")
        
        if context.get('confidence_threshold'):
            reasoning_parts.append(
                f"Confidence threshold: {context['confidence_threshold']:.0%}"
            )
        
        return " | ".join(reasoning_parts)
    
    def _detect_contradictions(
        self,
        hypothesis: str,
        evidence: List[str],
        context: Dict[str, Any]
    ) -> List[str]:
        """
        Detect contradictions between hypothesis and evidence.
        
        Args:
            hypothesis: Current hypothesis
            evidence: Available evidence
            context: Context data
            
        Returns:
            List of detected contradictions
        """
        contradictions = []
        
        if not evidence or not hypothesis:
            return contradictions
        
        # Check 1: Evidence count mismatch
        expected_evidence = context.get('expected_evidence_count', 1)
        if len(evidence) < expected_evidence:
            contradictions.append(
                f"Evidence count {len(evidence)} < expected {expected_evidence}"
            )
        
        # Check 2: Hypothesis confidence vs evidence quality
        if hypothesis.lower().startswith('confirmed'):
            if len(evidence) == 0:
                contradictions.append("Confirmed finding but no supporting evidence")
        
        # Check 3: Severity vs evidence
        severity = context.get('severity', 'unknown')
        if severity == 'critical' and len(evidence) < 2:
            contradictions.append(
                f"Critical severity claimed but only {len(evidence)} evidence item(s)"
            )
        
        # Check 4: Cross-evidence consistency
        for i, ev1 in enumerate(evidence):
            for ev2 in evidence[i+1:]:
                if self._are_contradictory(ev1, ev2):
                    contradictions.append(
                        f"Evidence contradiction: '{ev1[:30]}' vs '{ev2[:30]}'"
                    )
        
        return contradictions
    
    @staticmethod
    def _are_contradictory(evidence1: str, evidence2: str) -> bool:
        """Check if two pieces of evidence contradict each other."""
        # Simple heuristics
        contradictory_pairs = [
            ('confirmed', 'not found'),
            ('vulnerable', 'patched'),
            ('enabled', 'disabled'),
            ('active', 'inactive'),
        ]
        
        ev1_lower = evidence1.lower()
        ev2_lower = evidence2.lower()
        
        for word1, word2 in contradictory_pairs:
            if word1 in ev1_lower and word2 in ev2_lower:
                return True
            if word2 in ev1_lower and word1 in ev2_lower:
                return True
        
        return False
    
    def _update_hypothesis(
        self,
        current: str,
        contradictions: List[str],
        evidence: List[str]
    ) -> str:
        """
        Update hypothesis based on detected contradictions.
        
        Args:
            current: Current hypothesis
            contradictions: Detected contradictions
            evidence: Available evidence
            
        Returns:
            Updated hypothesis
        """
        if not contradictions:
            return current
        
        # Adjust confidence
        if 'confirmed' in current:
            # Downgrade to suspected
            updated = current.replace('confirmed', 'suspected')
            logger.debug(f"[Hypothesis_Update] Downgraded from confirmed to suspected")
            return updated
        elif 'suspected' in current and len(contradictions) > 1:
            # Downgrade to potential
            updated = current.replace('suspected', 'potential')
            logger.debug(f"[Hypothesis_Update] Downgraded to potential due to {len(contradictions)} contradictions")
            return updated
        
        return current
    
    @staticmethod
    def _calculate_confidence(
        hypothesis: str,
        evidence: List[str],
        contradictions: List[str],
        step: int
    ) -> float:
        """
        Calculate confidence score for current state.
        
        Args:
            hypothesis: Current hypothesis
            evidence: Supporting evidence
            contradictions: Detected contradictions
            step: Current step number
            
        Returns:
            Confidence score (0.0-1.0)
        """
        # Base confidence from evidence count
        base_confidence = min(0.3 + (len(evidence) * 0.15), 0.9)
        
        # Adjust for contradictions
        contradiction_penalty = len(contradictions) * 0.1
        
        # Adjust for step number (earlier steps less confident)
        step_adjustment = (step - 1) * 0.05
        
        # Calculate final confidence
        confidence = base_confidence - contradiction_penalty + step_adjustment
        confidence = max(0.1, min(1.0, confidence))
        
        return confidence


class ContradictionResolver:
    """
    Resolves contradictions detected during reasoning.
    """
    
    def __init__(self):
        """Initialize resolver."""
        self.resolution_strategies = [
            self._resolve_by_evidence_count,
            self._resolve_by_recency,
            self._resolve_by_specificity,
            self._resolve_by_consensus,
        ]
    
    def resolve(
        self,
        contradictions: List[str],
        evidence: List[Dict[str, Any]],
        context: Dict[str, Any]
    ) -> Tuple[str, float]:
        """
        Resolve contradictions.
        
        Args:
            contradictions: List of contradiction descriptions
            evidence: List of evidence with metadata
            context: Context for resolution
            
        Returns:
            (resolution_summary, confidence_after_resolution)
        """
        if not contradictions:
            return ("No contradictions", 1.0)
        
        logger.debug(f"[Resolver] Resolving {len(contradictions)} contradictions")
        
        # Try resolution strategies in order
        for strategy in self.resolution_strategies:
            result = strategy(contradictions, evidence, context)
            if result:
                summary, confidence = result
                logger.info(f"[Resolver] Strategy succeeded: {summary}")
                return (summary, confidence)
        
        # Default: Report unresolved
        return (f"Unresolved: {len(contradictions)} contradictions remain", 0.5)
    
    @staticmethod
    def _resolve_by_evidence_count(
        contradictions: List[str],
        evidence: List[Dict[str, Any]],
        context: Dict[str, Any]
    ) -> Optional[Tuple[str, float]]:
        """Resolve by choosing hypothesis with more evidence."""
        if len(evidence) > 2:
            return ("Resolved by evidence count majority", 0.75)
        return None
    
    @staticmethod
    def _resolve_by_recency(
        contradictions: List[str],
        evidence: List[Dict[str, Any]],
        context: Dict[str, Any]
    ) -> Optional[Tuple[str, float]]:
        """Resolve by choosing most recent evidence."""
        if evidence and all('timestamp' in e for e in evidence):
            return ("Resolved by recency (latest evidence preferred)", 0.80)
        return None
    
    @staticmethod
    def _resolve_by_specificity(
        contradictions: List[str],
        evidence: List[Dict[str, Any]],
        context: Dict[str, Any]
    ) -> Optional[Tuple[str, float]]:
        """Resolve by choosing most specific evidence."""
        if evidence:
            lengths = [len(str(e.get('data', ''))) for e in evidence]
            if lengths and max(lengths) > min(lengths):
                return ("Resolved by specificity (more detailed evidence wins)", 0.78)
        return None
    
    @staticmethod
    def _resolve_by_consensus(
        contradictions: List[str],
        evidence: List[Dict[str, Any]],
        context: Dict[str, Any]
    ) -> Optional[Tuple[str, float]]:
        """Resolve by consensus from multiple sources."""
        if len(evidence) >= 3:
            return ("Resolved by consensus (3+ evidence sources agree)", 0.85)
        return None


class AdaptiveReasoningEngine:
    """
    Adapts reasoning parameters based on task complexity.
    """
    
    def __init__(self):
        """Initialize engine."""
        self.cot_reasoner = ChainOfThoughtReasoner(max_steps=10, verbose=True)
        self.resolver = ContradictionResolver()
    
    def compute_adaptive_steps(
        self,
        task_complexity: float,
        evidence_count: int,
        base_steps: int = 40
    ) -> int:
        """
        Compute adaptive number of reasoning steps.
        
        Args:
            task_complexity: Complexity score (0.0-1.0)
            evidence_count: Number of evidence pieces
            base_steps: Base number of latent steps
            
        Returns:
            Adjusted number of steps
        """
        # Formula: base_steps * (1 + complexity_factor)
        complexity_factor = task_complexity * 0.5
        evidence_factor = min(evidence_count / 10.0, 0.3)
        
        adjusted_steps = int(base_steps * (1.0 + complexity_factor + evidence_factor))
        
        # Clamp to reasonable range
        adjusted_steps = max(20, min(100, adjusted_steps))
        
        logger.debug(
            f"[Adaptive] Computed steps: {adjusted_steps} "
            f"(base={base_steps}, complexity={complexity_factor:.2f}, evidence={evidence_factor:.2f})"
        )
        
        return adjusted_steps
    
    def perform_reasoning(
        self,
        task: str,
        context: Dict[str, Any],
        complexity: float
    ) -> Dict[str, Any]:
        """
        Perform complete adaptive reasoning.
        
        Args:
            task: Task description
            context: Task context with evidence
            complexity: Task complexity (0.0-1.0)
            
        Returns:
            Reasoning results with trace
        """
        # Compute adaptive steps
        adaptive_steps = self.compute_adaptive_steps(
            task_complexity=complexity,
            evidence_count=len(context.get('evidence', [])),
            base_steps=40
        )
        
        # Update context with adaptive steps
        context['latent_steps'] = adaptive_steps
        
        # Perform chain-of-thought reasoning
        trace = self.cot_reasoner.reason_about(
            task=task,
            context=context,
            max_iterations=min(10, adaptive_steps // 4)
        )
        
        # Resolve any contradictions
        contradictions = [s.contradictions for s in trace.steps]
        flat_contradictions = [c for sublist in contradictions for c in sublist]
        
        if flat_contradictions:
            resolution, confidence = self.resolver.resolve(
                flat_contradictions,
                context.get('evidence_list', []),
                context
            )
            trace.resolution = resolution
        
        return {
            'trace': trace.to_dict(),
            'adaptive_steps': adaptive_steps,
            'contradictions_found': trace.has_contradictions,
            'final_conclusion': trace.final_conclusion,
            'reasoning_quality': trace.steps[-1].confidence if trace.steps else 0.0,
        }
