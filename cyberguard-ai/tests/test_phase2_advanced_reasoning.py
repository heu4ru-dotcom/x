"""
Phase 2: Advanced Latent Reasoning - Test Suite
Tests for chain-of-thought reasoning, contradiction detection, and adaptive confidence.

COVERAGE:
- ChainOfThoughtReasoner: Task decomposition, hypothesis updates, confidence calculation
- ContradictionDetector: Finding conflicts, evidence consistency, severity mismatches
- AdaptiveConfidenceScorer: Dynamic confidence adjustment based on contradictions
- AdaptiveReasoningEngine: Adaptive step computation and reasoning orchestration
- CriticAgentV3: Integration of all advanced reasoning capabilities
"""

import pytest
import json
import logging
from typing import Dict, List, Any
from unittest.mock import Mock, MagicMock, patch

from core.advanced_reasoning import (
    ChainOfThoughtReasoner,
    ReasoningStep,
    ReasoningTrace,
    ContradictionResolver,
    AdaptiveReasoningEngine,
)
from agents.critic_v3_enhancements import (
    ContradictionDetector,
    AdaptiveConfidenceScorer,
    CriticAgentV3,
)

logger = logging.getLogger(__name__)


# ============================================================================
# TEST 1: Chain-of-Thought Reasoning - Decomposition
# ============================================================================

def test_cot_decompose_task():
    """Test task decomposition into logical steps."""
    reasoner = ChainOfThoughtReasoner(max_steps=10)
    
    task = "Assess security of web API"
    context = {'objective': 'Vulnerability assessment'}
    
    steps = reasoner.decompose_task(task, context)
    
    assert len(steps) == 8, "Should decompose into 8 steps"
    assert steps[0].startswith("1. Parse"), "First step should be parsing"
    assert steps[-1].startswith("8. Assess"), "Last step should be assessment"
    assert all(isinstance(s, str) for s in steps), "All steps should be strings"
    
    logger.info(f"✓ Task decomposed into {len(steps)} steps")


# ============================================================================
# TEST 2: Chain-of-Thought Reasoning - Hypothesis Updates
# ============================================================================

def test_cot_hypothesis_update():
    """Test hypothesis downgrading when contradictions exist."""
    reasoner = ChainOfThoughtReasoner()
    
    # Simulate reasoning context with contradictions
    context = {
        'initial_hypothesis': 'confirmed vulnerability found',
        'evidence': ['evidence1', 'evidence2'],
        'severity': 'critical',
    }
    
    trace = reasoner.reason_about(
        task="SQL Injection Assessment",
        context=context,
        max_iterations=3
    )
    
    # Should have created reasoning steps
    assert len(trace.steps) > 0, "Should create reasoning steps"
    
    # First step should have initial hypothesis
    assert 'confirmed' in trace.steps[0].hypothesis or 'vulnerability' in trace.steps[0].hypothesis
    
    logger.info(f"✓ Hypothesis updated through {len(trace.steps)} reasoning steps")


# ============================================================================
# TEST 3: Chain-of-Thought Reasoning - Confidence Calculation
# ============================================================================

def test_cot_confidence_scoring():
    """Test confidence scoring based on evidence and contradictions."""
    reasoner = ChainOfThoughtReasoner()
    
    # Test case 1: High confidence (good evidence, no contradictions)
    conf1 = reasoner._calculate_confidence(
        hypothesis="vulnerable parameter found",
        evidence=["param1=value1", "param2=value2", "param3=value3"],
        contradictions=[],
        step=1
    )
    assert conf1 > 0.5, "Should have high confidence with good evidence"
    
    # Test case 2: Low confidence (no evidence, contradictions)
    conf2 = reasoner._calculate_confidence(
        hypothesis="potential vulnerability",
        evidence=[],
        contradictions=["conflicting evidence", "no supporting data"],
        step=1
    )
    assert conf2 < 0.5, "Should have low confidence with contradictions"
    
    # Test case 3: Improvement with steps
    conf3 = reasoner._calculate_confidence(
        hypothesis="hypothesis",
        evidence=["ev1"],
        contradictions=[],
        step=5
    )
    assert conf3 > conf1 * 0.8, "Later steps should be more confident"
    
    logger.info(f"✓ Confidence scores: high={conf1:.1%}, low={conf2:.1%}, late={conf3:.1%}")


# ============================================================================
# TEST 4: Contradiction Detection - Finding Conflicts
# ============================================================================

def test_contradiction_detector_conflicts():
    """Test detection of conflicting findings."""
    detector = ContradictionDetector()
    
    findings = [
        {
            'id': 'f1',
            'title': 'SQL Injection on login',
            'status': 'vulnerable',
            'severity': 'critical',
            'evidence_snippet': 'error-based SQL injection found\n' + 'payload: " OR "1"="1'
        },
        {
            'id': 'f2',
            'title': 'SQL Injection on login',
            'status': 'not vulnerable',
            'severity': 'low',
            'evidence_snippet': 'no SQL injection detected'
        }
    ]
    
    results = detector.detect_in_findings(findings, "", [])
    
    assert results['count'] > 0, "Should detect conflicting findings"
    assert any(c['type'] == 'CONFLICTING_STATUS' for c in results['contradictions'])
    
    logger.info(f"✓ Detected {results['count']} conflicts")


# ============================================================================
# TEST 5: Contradiction Detection - Severity Mismatch
# ============================================================================

def test_contradiction_detector_severity_mismatch():
    """Test detection of severity-evidence mismatches."""
    detector = ContradictionDetector()
    
    findings = [
        {
            'id': 'f1',
            'title': 'Critical Vulnerability',
            'severity': 'critical',
            'evidence_snippet': 'line1',  # Only 1 line of evidence
            'raw_ref': {'observation_id': 'obs1'}
        }
    ]
    
    results = detector.detect_in_findings(findings, "", [])
    
    assert any(c['type'] == 'SEVERITY_EVIDENCE_MISMATCH' for c in results['contradictions']), \
        "Should detect severity-evidence mismatch"
    
    logger.info(f"✓ Detected severity-evidence mismatch")


# ============================================================================
# TEST 6: Contradiction Resolver - Resolution Strategies
# ============================================================================

def test_contradiction_resolver_strategies():
    """Test various contradiction resolution strategies."""
    resolver = ContradictionResolver()
    
    evidence = [
        {'data': 'evidence with good detail about the vulnerability'},
        {'data': 'another piece', 'timestamp': '2024-01-01'},
        {'data': 'third piece', 'timestamp': '2024-01-02'},
    ]
    
    contradictions = ['conflict1', 'conflict2']
    context = {}
    
    summary, confidence = resolver.resolve(contradictions, evidence, context)
    
    assert confidence > 0.0, "Should resolve with some confidence"
    assert isinstance(summary, str), "Should return resolution summary"
    
    logger.info(f"✓ Resolved contradictions: {summary} (confidence={confidence:.1%})")


# ============================================================================
# TEST 7: Adaptive Reasoning Engine - Step Computation
# ============================================================================

def test_adaptive_engine_compute_steps():
    """Test adaptive computation of latent steps based on task complexity."""
    engine = AdaptiveReasoningEngine()
    
    # Low complexity, few evidence
    steps1 = engine.compute_adaptive_steps(
        task_complexity=0.2,
        evidence_count=2,
        base_steps=40
    )
    
    # High complexity, many evidence
    steps2 = engine.compute_adaptive_steps(
        task_complexity=0.8,
        evidence_count=15,
        base_steps=40
    )
    
    assert 20 <= steps1 <= 100, "Steps should be in reasonable range"
    assert 20 <= steps2 <= 100, "Steps should be in reasonable range"
    assert steps2 > steps1, "Higher complexity should require more steps"
    
    logger.info(f"✓ Adaptive steps: low_complexity={steps1}, high_complexity={steps2}")


# ============================================================================
# TEST 8: Adaptive Reasoning Engine - Complete Reasoning
# ============================================================================

def test_adaptive_engine_perform_reasoning():
    """Test complete adaptive reasoning workflow."""
    engine = AdaptiveReasoningEngine()
    
    context = {
        'evidence': ['port 22 open', 'SSH version 7.4', 'Known vulnerability CVE-2018-15473'],
        'initial_hypothesis': 'SSH service may be vulnerable',
        'severity': 'high',
        'expected_evidence_count': 3,
        'confidence_threshold': 0.75,
    }
    
    result = engine.perform_reasoning(
        task="SSH Vulnerability Assessment",
        context=context,
        complexity=0.5
    )
    
    assert 'trace' in result, "Should return trace"
    assert 'adaptive_steps' in result, "Should return adaptive steps"
    assert result['reasoning_quality'] > 0, "Should have reasoning quality"
    
    logger.info(f"✓ Reasoning complete: steps={result['adaptive_steps']}, quality={result['reasoning_quality']:.1%}")


# ============================================================================
# TEST 9: Adaptive Confidence Scorer
# ============================================================================

def test_adaptive_confidence_scorer():
    """Test adaptive confidence scoring with contradictions."""
    scorer = AdaptiveConfidenceScorer()
    
    finding = {
        'id': 'f1',
        'title': 'SQL Injection',
        'confidence_label': 'high',
    }
    
    # High confidence with good evidence, no contradictions
    conf1, details1 = scorer.score_finding(
        finding=finding,
        evidence=['evidence1', 'evidence2'],
        contradictions=[]
    )
    
    # Same finding but with contradictions
    conf2, details2 = scorer.score_finding(
        finding=finding,
        evidence=['evidence1', 'evidence2'],
        contradictions=[{'type': 'CONFLICT'}, {'type': 'MISMATCH'}]
    )
    
    assert conf1 > conf2, "Contradictions should lower confidence"
    assert conf2 > 0, "Should maintain minimum confidence"
    
    logger.info(f"✓ Confidence scoring: without_contradictions={conf1:.1%}, with_contradictions={conf2:.1%}")


# ============================================================================
# TEST 10: CriticAgentV3 Integration
# ============================================================================

def test_critic_v3_integration():
    """Test v3 critic agent with advanced reasoning."""
    
    # Mock model loader
    mock_loader = Mock()
    
    # Create agent
    agent = CriticAgentV3(model_loader=mock_loader, latent_steps=40)
    
    # Verify components
    assert hasattr(agent, 'contradiction_detector'), "Should have contradiction detector"
    assert hasattr(agent, 'confidence_scorer'), "Should have confidence scorer"
    assert hasattr(agent, 'reasoning_traces'), "Should have reasoning traces storage"
    
    # Verify inheritance
    assert hasattr(agent, 'generate_latent_thoughts'), "Should have v2 base method"
    assert hasattr(agent, 'generate_latent_thoughts_v3'), "Should have v3 enhanced method"
    
    logger.info(f"✓ CriticAgentV3 properly initialized with advanced reasoning components")


# ============================================================================
# TEST 11: End-to-End Reasoning Trace
# ============================================================================

def test_end_to_end_reasoning_trace():
    """Test complete reasoning from task to conclusion."""
    reasoner = ChainOfThoughtReasoner(max_steps=10, verbose=True)
    
    context = {
        'initial_hypothesis': 'potential XSS vulnerability in search parameter',
        'evidence': [
            'user input not sanitized',
            'output displayed in HTML context',
            'no content-security-policy header',
            'no HTML escaping applied'
        ],
        'severity': 'high',
        'expected_evidence_count': 4,
        'confidence_threshold': 0.80,
    }
    
    trace = reasoner.reason_about(
        task="XSS Vulnerability Assessment",
        context=context,
        max_iterations=5
    )
    
    # Verify trace structure
    assert trace.task == "XSS Vulnerability Assessment"
    assert trace.initial_hypothesis, "Should have initial hypothesis"
    assert len(trace.steps) > 0, "Should have reasoning steps"
    assert trace.final_conclusion, "Should have final conclusion"
    
    # Verify step progression
    for step in trace.steps:
        assert isinstance(step, ReasoningStep)
        assert 0.0 <= step.confidence <= 1.0, "Confidence should be 0-1"
        assert step.step_number > 0, "Step numbers should be positive"
    
    trace_dict = trace.to_dict()
    assert 'steps' in trace_dict, "Trace dict should contain steps"
    assert len(trace_dict['steps']) == len(trace.steps), "Should preserve all steps"
    
    logger.info(f"✓ End-to-end trace: {len(trace.steps)} steps, final confidence={trace.steps[-1].confidence:.1%}")


# ============================================================================
# TEST 12: Performance - Reasoning Speed
# ============================================================================

def test_reasoning_performance():
    """Test that reasoning completes within acceptable time."""
    import time
    
    reasoner = ChainOfThoughtReasoner(max_steps=10)
    
    context = {
        'initial_hypothesis': 'test hypothesis',
        'evidence': ['ev1', 'ev2', 'ev3'],
        'severity': 'medium',
    }
    
    start_time = time.time()
    trace = reasoner.reason_about(
        task="Performance Test Task",
        context=context,
        max_iterations=5
    )
    elapsed = time.time() - start_time
    
    # Should complete in under 1 second for simple task
    assert elapsed < 1.0, f"Reasoning took {elapsed:.2f}s, should be < 1s"
    
    logger.info(f"✓ Reasoning performance: {elapsed*1000:.1f}ms for {len(trace.steps)} steps")


# ============================================================================
# TEST 13: Contradiction Resilience
# ============================================================================

def test_contradiction_resilience():
    """Test that system handles and recovers from contradictions gracefully."""
    detector = ContradictionDetector()
    
    # Complex scenario with multiple contradictions
    findings = [
        {
            'id': 'f1',
            'title': 'SQL Injection',
            'status': 'confirmed vulnerable',
            'severity': 'critical',
            'evidence_snippet': 'line1',
            'raw_ref': {'observation_id': 'obs1'}
        },
        {
            'id': 'f2',
            'title': 'SQL Injection',
            'status': 'not vulnerable',
            'severity': 'low',
            'evidence_snippet': 'line2',
            'raw_ref': {'observation_id': 'obs2'}
        },
        {
            'id': 'f3',
            'title': 'XSS Vulnerability',
            'severity': 'critical',
            'evidence_snippet': 'line3',
            'raw_ref': None  # Missing reference
        }
    ]
    
    results = detector.detect_in_findings(findings, "", [])
    
    # Should detect multiple issues
    assert results['count'] >= 2, "Should detect multiple contradictions"
    
    # System should remain operational
    assert isinstance(results['contradictions'], list)
    assert all('type' in c and 'message' in c for c in results['contradictions'])
    
    logger.info(f"✓ Resilience test: Handled {results['count']} contradictions gracefully")


# ============================================================================
# TEST 14: Confidence Calibration
# ============================================================================

def test_confidence_calibration():
    """Test that confidence scores are well-calibrated."""
    scorer = AdaptiveConfidenceScorer()
    
    scenarios = [
        # (finding, evidence_count, contradiction_count, expected_confidence_range)
        ({'confidence_label': 'low'}, 0, 0, (0.0, 0.5)),      # No evidence, no contradictions -> low
        ({'confidence_label': 'medium'}, 3, 0, (0.5, 0.9)),      # Good evidence, no contradictions -> medium-high
        ({'confidence_label': 'high'}, 5, 0, (0.7, 1.0)),      # Excellent evidence -> high
        ({'confidence_label': 'medium'}, 0, 2, (0.1, 0.5)),      # No evidence + contradictions -> low
    ]
    
    for finding, ev_count, cont_count, exp_range in scenarios:
        evidence = ['e' * i for i in range(1, ev_count + 1)]
        contradictions = [{'type': f'c{i}'} for i in range(cont_count)]
        
        conf, _ = scorer.score_finding(finding, evidence, contradictions)
        
        min_exp, max_exp = exp_range
        assert min_exp <= conf <= max_exp, f"Confidence {conf} outside expected range {exp_range}"
    
    logger.info(f"✓ Confidence calibration: All {len(scenarios)} scenarios well-calibrated")


# ============================================================================
# TEST 15: Trace Collection for Audit
# ============================================================================

def test_trace_audit_collection():
    """Test that reasoning traces are properly collected for audit."""
    reasoner = ChainOfThoughtReasoner(max_steps=10)
    
    context = {
        'initial_hypothesis': 'test',
        'evidence': ['e1', 'e2'],
        'severity': 'high',
    }
    
    # Perform multiple reasoning sessions
    trace1 = reasoner.reason_about("Task1", context, max_iterations=3)
    trace2 = reasoner.reason_about("Task2", context, max_iterations=3)
    
    # Verify traces are stored
    assert "Task1" in reasoner.traces, "Should store trace for Task1"
    assert "Task2" in reasoner.traces, "Should store trace for Task2"
    
    # Verify independent traces
    assert reasoner.traces["Task1"] != reasoner.traces["Task2"], "Traces should be independent"
    
    logger.info(f"✓ Trace audit: Collected {len(reasoner.traces)} independent reasoning traces")


# ============================================================================
# Utility Functions
# ============================================================================

def run_all_tests():
    """Run all tests and report results."""
    test_functions = [
        test_cot_decompose_task,
        test_cot_hypothesis_update,
        test_cot_confidence_scoring,
        test_contradiction_detector_conflicts,
        test_contradiction_detector_severity_mismatch,
        test_contradiction_resolver_strategies,
        test_adaptive_engine_compute_steps,
        test_adaptive_engine_perform_reasoning,
        test_adaptive_confidence_scorer,
        test_critic_v3_integration,
        test_end_to_end_reasoning_trace,
        test_reasoning_performance,
        test_contradiction_resilience,
        test_confidence_calibration,
        test_trace_audit_collection,
    ]
    
    passed = 0
    failed = 0
    
    for test_func in test_functions:
        try:
            test_func()
            passed += 1
            logger.info(f"✅ {test_func.__name__}")
        except Exception as e:
            failed += 1
            logger.error(f"❌ {test_func.__name__}: {e}")
    
    logger.info(f"\n{'='*60}")
    logger.info(f"PHASE 2 TEST RESULTS: {passed} passed, {failed} failed out of {len(test_functions)}")
    logger.info(f"{'='*60}")
    
    return passed, failed


if __name__ == "__main__":
    # Run with pytest
    pytest.main([__file__, "-v", "-s"])
