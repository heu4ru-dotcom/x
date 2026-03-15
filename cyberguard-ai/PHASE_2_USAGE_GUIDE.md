## Phase 2 Usage Guide - Advanced Latent Reasoning

### Quick Start in 5 Minutes

#### Option 1: Use Enhanced Critic Agent (Recommended)

```python
from agents.critic_v3_enhancements import CriticAgentV3
from core.latent_mas import WorkingMemory

# Initialize critic with advanced reasoning
critic = CriticAgentV3(model_loader=your_model_loader, latent_steps=40)

# Generate enhanced findings with COT and contradiction detection
enhanced_narrative = critic.generate_latent_thoughts_v3(
    task="Penetration Test Assessment",
    previous_memory=scanner_memory,  # From Scanner agent
    iteration=1,
    enable_cot=True,                          # Enable chain-of-thought
    enable_contradiction_detection=True       # Enable contradiction detection
)

print(enhanced_narrative)
# Output includes:
# [CHAIN_OF_THOUGHT_ANALYSIS]
#   - Adaptive steps computed
#   - Reasoning steps performed
#   - Final conclusion with confidence
# [/CHAIN_OF_THOUGHT_ANALYSIS]
# [CONTRADICTION_DETECTION_REPORT]
#   - Contradictions found
#   - Types and severity
# [/CONTRADICTION_DETECTION_REPORT]
```

#### Option 2: Manual Chain-of-Thought Reasoning

```python
from core.advanced_reasoning import ChainOfThoughtReasoner

reasoner = ChainOfThoughtReasoner(max_steps=10, verbose=True)

# Define reasoning context
context = {
    'initial_hypothesis': 'SQL Injection vulnerability found',
    'evidence': [
        'Parameter not sanitized',
        'Error-based injection successful',
        'Data exfiltration possible'
    ],
    'severity': 'critical',
    'expected_evidence_count': 3,
    'confidence_threshold': 0.80,
}

# Perform reasoning
trace = reasoner.reason_about(
    task="SQL Injection Vulnerability Assessment",
    context=context,
    max_iterations=5  # Number of reasoning cycles
)

# Access results
print(f"Total Steps: {trace.total_steps}")
print(f"Final Conclusion: {trace.final_conclusion}")
print(f"Confidence: {trace.steps[-1].confidence:.1%}")
print(f"Contradictions Found: {trace.has_contradictions}")

# Get audit trail as JSON for logging
audit_trail = trace.to_dict()
```

#### Option 3: Contradiction Detection Only

```python
from agents.critic_v3_enhancements import ContradictionDetector

detector = ContradictionDetector()

# Findings from security scan
findings = [
    {
        'id': 'CVE-001',
        'title': 'SQL Injection',
        'status': 'confirmed',
        'severity': 'critical',
        'evidence_snippet': 'error-based injection works',
        'raw_ref': {'observation_id': 'obs-1'}
    },
    # ... more findings
]

# Detect contradictions
results = detector.detect_in_findings(
    findings=findings,
    evidence=raw_evidence_text,
    pack_observations=evidence_pack_observations
)

# Process results
print(f"Contradictions Found: {results['count']}")

for contradiction in results['contradictions']:
    print(f"  Type: {contradiction['type']}")
    print(f"  Message: {contradiction['message']}")
    print(f"  Severity: {contradiction['severity']}")
    print()

# Apply confidence adjustments
for finding in findings:
    finding_id = finding['id']
    if finding_id in results['confidence_adjustments']:
        penalty = results['confidence_adjustments'][finding_id]
        original_conf = finding.get('confidence_score', 0.8)
        finding['confidence_score'] = max(0.1, original_conf - penalty)
        finding['adjusted_by_contradiction'] = True
```

#### Option 4: Adaptive Confidence Scoring

```python
from agents.critic_v3_enhancements import AdaptiveConfidenceScorer

scorer = AdaptiveConfidenceScorer()

finding = {
    'title': 'XSS Vulnerability',
    'confidence_label': 'high',  # high, medium, or low
}

evidence = [
    'User input not sanitized',
    'Payload executed in browser',
    'Session cookie accessible'
]

contradictions = [
    {'type': 'EVIDENCE_NOT_FOUND'},
]

# Score the finding
adjusted_confidence, details = scorer.score_finding(
    finding=finding,
    evidence=evidence,
    contradictions=contradictions
)

print(f"Base Confidence: {details['base_confidence']:.1%}")
print(f"Evidence Boost: +{details['evidence_boost']:.1%}")
print(f"Contradiction Penalty: -{details['contradiction_penalty']:.1%}")
print(f"Adjusted Confidence: {adjusted_confidence:.1%}")
```

#### Option 5: Adaptive Step Computation

```python
from core.advanced_reasoning import AdaptiveReasoningEngine

engine = AdaptiveReasoningEngine()

# Compute adaptive steps based on complexity
adaptive_steps = engine.compute_adaptive_steps(
    task_complexity=0.6,      # 0.0-1.0, where 1.0 is max complexity
    evidence_count=8,          # Number of evidence pieces
    base_steps=40              # Default latent steps
)

print(f"Adaptive Steps Computed: {adaptive_steps}")
# Example: 40 × (1.0 + 0.3 + 0.3) = 40 × 1.6 = 64 steps

# Use in reasoning
result = engine.perform_reasoning(
    task="Complex Security Assessment",
    context={
        'initial_hypothesis': 'Multiple vulnerabilities present',
        'evidence': ['ev1', 'ev2', 'ev3', 'ev4', 'ev5'],
        'severity': 'high',
    },
    complexity=0.6
)

print(f"Reasoning Quality: {result['reasoning_quality']:.1%}")
```

---

### Integration Examples

#### With Phase 1 Cache System

```python
from core.cache_manager import CacheManager
from core.advanced_reasoning import ChainOfThoughtReasoner

cache_mgr = CacheManager()
reasoner = ChainOfThoughtReasoner()

# Get or compute reasoning trace
trace_key = f"cot_trace_{finding_id}"
cached = cache_mgr.get(trace_key)

if cached:
    # Use cached trace
    from core.advanced_reasoning import ReasoningTrace
    trace = ReasoningTrace(**cached)
else:
    # Compute new trace
    trace = reasoner.reason_about(task, context)
    
    # Cache for future use
    cache_mgr.put(trace_key, trace.to_dict(), ttl=3600)

print(f"Used cached trace: {cached is not None}")
```

#### With Discovery Results

```python
from core.advanced_reasoning import AdaptiveReasoningEngine
from core.discovery import RouteDiscoveryAgent

# Get discovery results
discovery = RouteDiscoveryAgent(...)
routes = discovery.discover_routes(target)

# Adapt reasoning to discovery complexity
engine = AdaptiveReasoningEngine()
adaptive_steps = engine.compute_adaptive_steps(
    task_complexity=0.5,
    evidence_count=len(routes),  # Use discovery result count
    base_steps=40
)

# Reasoning with adaptive steps
context = {
    'initial_hypothesis': f'Analyzing {len(routes)} discovered routes',
    'evidence': [f'Route: {r}' for r in routes[:5]],
    'severity': 'medium',
}

result = engine.perform_reasoning(task, context, complexity=0.5)
```

---

### Configuration

#### Feature Flags (CriticV3)

```python
critic = CriticAgentV3(model_loader, latent_steps=50)

# All features enabled (production recommended)
narrative = critic.generate_latent_thoughts_v3(
    task, memory,
    enable_cot=True,
    enable_contradiction_detection=True
)

# Only COT (faster)
narrative = critic.generate_latent_thoughts_v3(
    task, memory,
    enable_cot=True,
    enable_contradiction_detection=False
)

# Only contradiction detection (lighter)
narrative = critic.generate_latent_thoughts_v3(
    task, memory,
    enable_cot=False,
    enable_contradiction_detection=True
)

# Default (v2 baseline)
narrative = critic.generate_latent_thoughts_v3(
    task, memory,
    enable_cot=False,
    enable_contradiction_detection=False
)
```

#### ChainOfThoughtReasoner Parameters

```python
reasoner = ChainOfThoughtReasoner(
    max_steps=10,    # Maximum reasoning iterations (default: 10)
    verbose=True     # Log detailed reasoning (default: False)
)
```

#### AdaptiveReasoningEngine Parameters

```python
engine.compute_adaptive_steps(
    task_complexity=0.5,       # 0.0 (simple) to 1.0 (complex)
    evidence_count=10,         # Number of evidence pieces
    base_steps=40              # Base latent steps (default: 40)
)
# Returns: 20-100 (auto-clamped)
```

---

### Data Structures

#### Input: ReasoningContext
```python
context = {
    'initial_hypothesis': str,          # Starting assumption
    'evidence': List[str],              # Supporting evidence
    'severity': str,                    # 'critical', 'high', 'medium', 'low'
    'expected_evidence_count': int,     # Expected pieces of evidence
    'confidence_threshold': float,      # 0.0-1.0, when to stop reasoning
}
```

#### Output: ReasoningTrace
```python
trace = {
    'task': str,
    'initial_hypothesis': str,
    'steps': [
        {
            'step': int,
            'hypothesis': str,
            'evidence': List[str],
            'reasoning': str,
            'confidence': float,  # 0.0-1.0
            'contradictions': List[str],
            'timestamp': str,
        }
    ],
    'final_conclusion': str,
    'total_steps': int,
    'has_contradictions': bool,
    'resolution': str,
}
```

#### Output: ContradictionResult
```python
{
    'finding_id': str,
    'type': str,  # One of:
                   # - 'SEVERITY_EVIDENCE_MISMATCH'
                   # - 'CONFLICTING_STATUS'
                   # - 'EVIDENCE_NOT_FOUND'
                   # - 'CROSS_EVIDENCE_CONFLICT'
    'message': str,
    'severity': str,  # 'critical', 'high', 'medium'
}
```

---

### Error Handling

All Phase 2 components handle errors gracefully:

```python
from core.advanced_reasoning import ChainOfThoughtReasoner
import logging

logger = logging.getLogger(__name__)

try:
    trace = reasoner.reason_about(task, context)
except Exception as e:
    logger.warning(f"Reasoning failed: {e}")
    # Returns minimal valid trace with confidence 0.1
    trace = ReasoningTrace(task=task)
```

---

### Testing

Run the full Phase 2 test suite:

```bash
# All tests
python -m pytest tests/test_phase2_advanced_reasoning.py -v

# Specific test
python -m pytest tests/test_phase2_advanced_reasoning.py::test_cot_decompose_task -v

# With output
python -m pytest tests/test_phase2_advanced_reasoning.py -v -s

# Coverage
python -m pytest tests/test_phase2_advanced_reasoning.py --cov=core.advanced_reasoning
```

---

### Performance Tips

1. **Cache Reasoning Traces**: Store traces for frequently assessed findings
2. **Batch Process**: Process multiple findings together
3. **Adjust Complexity**: Lower complexity for faster results
4. **Feature Flags**: Disable contradiction detection if speed critical
5. **Limit Evidence**: Use top 5-10 evidence pieces only

---

### Troubleshooting

**Q: "Contradictions not detected"**
- A: Ensure `enable_contradiction_detection=True` in CriticV3
- A: Check that findings have `raw_ref` fields with `observation_id`

**Q: "Confidence scores too high/low"**
- A: Verify evidence count matches actual evidence
- A: Check that contradiction_label is correctly set

**Q: "Reasoning takes too long"**
- A: Reduce `max_iterations` in ChainOfThoughtReasoner
- A: Lower `task_complexity` for adaptive steps
- A: Disable `enable_cot` if not needed

**Q: "Memory usage high"**
- A: Reduce number of findings processed at once
- A: Clear reasoning_traces periodically
- A: Use caching to avoid recomputation

---

### Documentation References

- **Architecture**: [PHASE_2_IMPLEMENTATION_REPORT.md](PHASE_2_IMPLEMENTATION_REPORT.md)
- **Quick Reference**: [PHASE_2_INDEX.md](PHASE_2_INDEX.md)
- **Summary**: [PHASE_2_SUMMARY.md](PHASE_2_SUMMARY.md)
- **API Docs**: Docstrings in source files
- **Tests**: [tests/test_phase2_advanced_reasoning.py](tests/test_phase2_advanced_reasoning.py)

---

### Need Help?

- Check the test files for usage examples
- Review docstrings in source modules
- Look at PHASE_2_IMPLEMENTATION_REPORT.md for detailed architecture
- Run tests to see components in action

Happy reasoning! 🧠✨
