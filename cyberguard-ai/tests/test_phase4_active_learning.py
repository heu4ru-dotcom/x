"""
Phase 4: Active Learning System - Comprehensive Test Suite

Tests for:
- ScannerAgentV2 with reasoning integration
- Evidence complexity analysis
- Adaptive step computation
- COT-based finding validation
- Active learning feedback loop
- Metrics collection
"""

import pytest
import json
import asyncio
from unittest.mock import Mock, AsyncMock, patch
from dataclasses import asdict

from agents.scanner_v2 import (
    ScannerAgentV2,
    EvidenceComplexityAnalyzer,
    LearningState,
    ScanFeedback,
    ScanMetrics,
    create_scanner_v2,
)


# ============================================================================
# TEST 1-3: LearningState and ScanFeedback
# ============================================================================

def test_learning_state_initialization():
    """Test LearningState dataclass."""
    state = LearningState()
    
    assert state.evidence_seen == 0
    assert state.findings_verified == 0
    assert state.false_positives == 0
    assert state.confidence_mean == 0.0
    assert isinstance(state.reasoning_traces, list)
    
    # Test to_dict
    state_dict = state.to_dict()
    assert 'evidence_seen' in state_dict
    assert 'last_update' in state_dict
    
    print("✓ LearningState initialization test passed")


def test_scan_feedback_creation():
    """Test ScanFeedback dataclass."""
    feedback = ScanFeedback(
        finding_id="vuln_001",
        verified=True,
        confidence_before=0.6,
        confidence_after=0.92,
        reasoning_steps=8,
        cot_trace="reasoning trace",
    )
    
    assert feedback.finding_id == "vuln_001"
    assert feedback.verified is True
    assert feedback.confidence_after > feedback.confidence_before
    assert 'timestamp' in asdict(feedback)
    
    print("✓ ScanFeedback creation test passed")


def test_scan_metrics_serialization():
    """Test ScanMetrics dataclass."""
    metrics = ScanMetrics(
        evidence_lines=2500,
        evidence_complexity=7.2,
        tool_count=3,
        finding_count=24,
        findings_verified=22,
        verification_accuracy=0.917,
        adaptive_steps=16,
        reasoning_time_ms=145.5,
        total_time_ms=2340.3,
    )
    
    metrics_dict = metrics.to_dict()
    
    assert metrics_dict['evidence_lines'] == 2500
    assert metrics_dict['evidence_complexity'] == 7.2
    assert metrics_dict['verification_accuracy'] == 0.917
    assert 'adaptive_steps' in metrics_dict
    
    print("✓ ScanMetrics serialization test passed")


# ============================================================================
# TEST 4-5: EvidenceComplexityAnalyzer
# ============================================================================

def test_complexity_analyzer_simple_evidence():
    """Test complexity analysis on simple evidence."""
    analyzer = EvidenceComplexityAnalyzer()
    
    simple_evidence = """
    [EXECUTE] nmap -sV target.com [/EXECUTE]
    [TOOL OUTPUT]
    Host: target.com
    Port 80/tcp open http
    [/TOOL OUTPUT]
    """
    
    result = analyzer.analyze(simple_evidence)
    
    assert 'complexity' in result
    assert 'line_count' in result
    assert 'tool_count' in result
    assert result['complexity'] < 5.0  # Should be low complexity
    assert result['tool_count'] >= 1
    
    print(f"✓ Simple evidence complexity analysis: {result['complexity']:.1f}/10")


def test_complexity_analyzer_complex_evidence():
    """Test complexity analysis on complex evidence."""
    analyzer = EvidenceComplexityAnalyzer()
    
    # Create complex evidence with multiple tools and findings
    complex_evidence = """
    [RAW_FILE name=nmap.txt tool=nmap sha256=abc123]
    """ + "\n".join([
        f"Port {80+i}/tcp open service_{i}\nCRITICAL: Finding {i}"
        for i in range(10)
    ]) + """
    [/RAW_FILE]
    
    [RAW_FILE name=nikto.txt tool=nikto sha256=def456]
    """ + "\n".join([
        f"HIGH: SQL injection at /page_{i}\nMedium: MISCONFIGURATION detected"
        for i in range(5)
    ]) + """
    [/RAW_FILE]
    """
    
    result = analyzer.analyze(complex_evidence)
    
    assert result['complexity'] > 3.5  # Should be moderate-high complexity
    assert result['tool_count'] >= 2
    assert result['finding_density'] > 0  # Should have findings
    
    print(f"✓ Complex evidence complexity analysis: {result['complexity']:.1f}/10")


# ============================================================================
# TEST 6-8: ScannerAgentV2 Initialization and Methods
# ============================================================================

def test_scanner_v2_initialization():
    """Test ScannerAgentV2 initialization."""
    mock_loader = Mock()
    
    scanner = ScannerAgentV2(
        model_loader=mock_loader,
        latent_steps=40,
        budget=None,
    )
    
    assert scanner.reasoning_engine is not None
    assert scanner.cot_reasoner is not None
    assert scanner.complexity_analyzer is not None
    assert isinstance(scanner.learning_state, LearningState)
    assert isinstance(scanner.current_metrics, ScanMetrics)
    
    print("✓ ScannerAgentV2 initialization test passed")


def test_scanner_v2_complexity_analysis():
    """Test complexity analysis in scanner."""
    mock_loader = Mock()
    scanner = ScannerAgentV2(model_loader=mock_loader)
    
    evidence = """
    [EXECUTE] nmap -sV target.com [/EXECUTE]
    Host: target.com
    Port 80/tcp open http Apache/2.4.41
    Port 443/tcp open https
    PORT 3306/tcp open mysql CRITICAL: Exposed database
    """
    
    complexity = scanner._analyze_evidence_complexity(evidence)
    
    assert 'complexity' in complexity
    assert 0 <= complexity['complexity'] <= 10.0
    assert complexity['line_count'] > 0
    
    print(f"✓ Scanner complexity analysis: {complexity['complexity']:.1f}/10")


@pytest.mark.asyncio
async def test_scanner_v2_adaptive_steps():
    """Test adaptive step computation."""
    mock_loader = Mock()
    scanner = ScannerAgentV2(model_loader=mock_loader)
    
    # Mock the reasoning engine
    scanner.reasoning_engine.compute_adaptive_steps = Mock(return_value=16)
    
    complexity = {
        'complexity': 7.2,
        'line_count': 2500,
        'tool_count': 3,
        'finding_density': 2.5,
    }
    
    steps = await scanner._compute_adaptive_steps(complexity)
    
    assert 8 <= steps <= 32
    assert steps == 16  # From mock
    
    print(f"✓ Adaptive steps computation: {steps} steps")


# ============================================================================
# TEST 9-10: COT Validation and Learning
# ============================================================================

@pytest.mark.asyncio
async def test_scanner_v2_cot_validation():
    """Test COT-based finding validation."""
    mock_loader = Mock()
    scanner = ScannerAgentV2(model_loader=mock_loader)
    
    # Mock COT reasoner
    scanner.cot_reasoner.reason = AsyncMock(return_value={
        'trace': [
            {'step': 1, 'hypothesis': 'Testing', 'confidence': 0.8},
            {'step': 2, 'hypothesis': 'Evidence found', 'confidence': 0.9},
        ]
    })
    
    finding = {
        'id': 'vuln_001',
        'title': 'SQL Injection',
        'description': 'Potential SQL injection',
        'severity': 'HIGH',
    }
    
    evidence = "SELECT * FROM users; Database exposed"
    
    validated = await scanner._validate_finding_with_cot(
        finding=finding,
        evidence=evidence,
        steps=8,
    )
    
    assert 'confidence_score' in validated
    assert 'reasoning_trace' in validated
    assert 'verified' in validated
    assert 0 <= validated['confidence_score'] <= 1.0
    
    print(f"✓ COT validation: confidence={validated['confidence_score']:.2f}")


def test_scanner_v2_learning_feedback():
    """Test learning feedback recording."""
    mock_loader = Mock()
    scanner = ScannerAgentV2(model_loader=mock_loader)
    
    finding = {
        'id': 'vuln_001',
        'title': 'SQL Injection',
        'confidence_score': 0.92,
        'reasoning_steps': 8,
        'reasoning_trace': [{'step': 1, 'confidence': 0.9}],
    }
    
    # Record feedback
    scanner._record_finding_feedback(
        finding=finding,
        verified=True,
        confidence_before=0.6,
    )
    
    assert len(scanner.scan_feedback_history) == 1
    assert scanner.learning_state.findings_verified == 1
    assert scanner.learning_state.false_positives == 0
    
    print("✓ Learning feedback recording test passed")


# ============================================================================
# TEST 11-13: Full Integration and Metrics
# ============================================================================

@pytest.mark.asyncio
async def test_scanner_v2_think_with_reasoning():
    """Test enhanced think() with reasoning."""
    mock_loader = Mock()
    scanner = ScannerAgentV2(model_loader=mock_loader)
    
    # Mock parent think() method
    scanner.think = Mock(return_value={
        'findings': [
            {
                'id': 'vuln_001',
                'title': 'SQL Injection',
                'severity': 'HIGH',
                'description': 'Potential SQL injection',
            }
        ],
        'status': 'success',
    })
    
    # Mock COT reasoning
    scanner.cot_reasoner.reason = AsyncMock(return_value={
        'trace': [
            {'step': 1, 'confidence': 0.95},
        ]
    })
    
    evidence = "SELECT * FROM users where 1=1"
    
    results = await scanner.think_with_reasoning(
        task="Scan target.com",
        evidence=evidence,
    )
    
    assert 'findings' in results
    assert 'metrics' in results
    assert 'learning_state' in results
    assert results['reasoning_enabled'] is True
    assert 'total_time_ms' in results['metrics']
    
    print(f"✓ Enhanced think() test passed")


@pytest.mark.asyncio
async def test_scanner_v2_learning_state_update():
    """Test learning state update."""
    mock_loader = Mock()
    scanner = ScannerAgentV2(model_loader=mock_loader)
    
    # Add multiple feedbacks
    for i in range(5):
        scanner.scan_feedback_history.append(
            ScanFeedback(
                finding_id=f"vuln_{i:03d}",
                verified=i % 2 == 0,  # Alternate verified/not verified
                confidence_before=0.5,
                confidence_after=0.5 + (i * 0.05),
                reasoning_steps=8,
                cot_trace="test",
            )
        )
    
    # Update learning state
    await scanner._update_learning_state()
    
    state = scanner.learning_state
    assert state.findings_verified == 3  # 0, 2, 4
    assert state.false_positives == 2
    assert state.confidence_mean > 0
    assert state.confidence_std >= 0
    
    print(
        f"✓ Learning state update: "
        f"verified={state.findings_verified}, "
        f"fp={state.false_positives}, "
        f"confidence={state.confidence_mean:.3f}±{state.confidence_std:.3f}"
    )


# ============================================================================
# TEST 14-15: Recommendations and Factory
# ============================================================================

@pytest.mark.asyncio
async def test_scanner_v2_strategy_recommendation():
    """Test strategy recommendation."""
    mock_loader = Mock()
    scanner = ScannerAgentV2(model_loader=mock_loader)
    
    # Add feedback history
    for i in range(5):
        scanner.scan_feedback_history.append(
            ScanFeedback(
                finding_id=f"vuln_{i}",
                verified=i < 4,  # 4/5 verified = 80% accuracy
                confidence_before=0.5,
                confidence_after=0.85 + (i * 0.02),
                reasoning_steps=8,
                cot_trace="test",
            )
        )
    
    recommendations = await scanner.recommend_next_strategy()
    
    assert 'verification_rate' in recommendations
    assert 'false_positive_rate' in recommendations
    assert 'reasoning_level' in recommendations
    assert recommendations['verification_rate'] == 0.8
    
    print(f"✓ Strategy recommendation: {recommendations['reasoning_level']} level")


def test_scanner_v2_factory():
    """Test factory function."""
    mock_loader = Mock()
    
    scanner = create_scanner_v2(
        model_loader=mock_loader,
        latent_steps=40,
        budget=None,
    )
    
    assert isinstance(scanner, ScannerAgentV2)
    assert scanner.reasoning_engine is not None
    
    print("✓ Factory function test passed")


# ============================================================================
# Integration Tests
# ============================================================================

@pytest.mark.asyncio
async def test_phase4_integration_flow():
    """Test complete Phase 4 integration flow."""
    mock_loader = Mock()
    scanner = ScannerAgentV2(model_loader=mock_loader)
    
    # Setup mocks
    scanner.think = Mock(return_value={
        'findings': [
            {'id': '1', 'title': 'SQL Injection', 'severity': 'HIGH'},
            {'id': '2', 'title': 'XSS', 'severity': 'MEDIUM'},
        ],
        'status': 'success',
    })
    
    scanner.cot_reasoner.reason = AsyncMock(return_value={
        'trace': [{'step': 1, 'confidence': 0.85}]
    })
    
    evidence = "SELECT * FROM users"
    
    # Run enhanced thinking
    results = await scanner.think_with_reasoning(
        task="Test scan",
        evidence=evidence,
    )
    
    # Update learning
    await scanner._update_learning_state()
    
    # Get recommendations
    recommendations = await scanner.recommend_next_strategy()
    
    # Verify flow
    assert len(results['findings']) == 2
    assert 'metrics' in results
    assert recommendations.get('verification_rate', 0) >= 0
    
    print("✓ Phase 4 integration flow test passed")


if __name__ == "__main__":
    print("\n" + "="*70)
    print("Phase 4: Active Learning System - Test Suite")
    print("="*70 + "\n")
    
    pytest.main([__file__, "-v", "--tb=short"])
