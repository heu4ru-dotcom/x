# Phase 4: Active Learning System - Implementation Plan

**Date**: 2026-02-26  
**Status**: Planning  
**Previous Completion**: Phase 1-3 (100% tests passing)

---

## Phase 4 Objectives

### Primary Goals

1. **Integrate AdaptiveReasoningEngine into Scanner Loop** ✓
   - Enhance `think()` method with COT reasoning
   - Dynamic step computation based on evidence complexity
   - Confidence scoring for findings

2. **Implement Active Learning Feedback Loop** ✓
   - Learn from scanner outcomes
   - Refine discovery strategy based on results
   - Adapt fingerprinting complexity

3. **Execution Signature Protection** ✓
   - Protect v2 integration files
   - Update execution_signature.py
   - Maintain security guarantees

4. **Manual Verification** ✓
   - Test on testhtml5.vulnweb.com
   - Monitor performance metrics
   - Validate 5-8x speedup

---

## Current Architecture

### Scanner Flow (Current)

```
ScannerAgent.think()
  ├─ Generate prompt
  ├─ Call LLM
  ├─ Parse tool output
  ├─ Generate latent thoughts (40 steps max)
  ├─ Analyze findings
  └─ Return results
```

### Proposed Enhancement (Phase 4)

```
ScannerAgent.think() [Enhanced]
  ├─ Generate prompt
  ├─ Analyze evidence complexity (NEW)
  ├─ Compute adaptive steps (NEW)
  │  └─ Via AdaptiveReasoningEngine
  ├─ Call LLM with COT traces (NEW)
  ├─ Parse tool output
  ├─ COT-based finding validation (NEW)
  ├─ Confidence scoring (NEW)
  ├─ Generate latent thoughts (40 steps)
  ├─ Analyze findings
  ├─ Update learning state (NEW)
  └─ Return results with metrics (NEW)
```

---

## Implementation Components

### 1. ScannerAgentV2 Enhancement

**File**: `agents/scanner_v2.py`

**New Methods**:
```python
class ScannerAgentV2(ScannerAgent):
    """Scanner with active learning capabilities."""
    
    def __init__(self, model_loader, latent_steps=40, budget=None):
        super().__init__(model_loader, latent_steps, budget)
        self.reasoning_engine = AdaptiveReasoningEngine()
        self.learning_state = {}
        self.thinking_traces = []
    
    async def think_with_reasoning(self, task, memory=None):
        """Enhanced think() with COT reasoning."""
        # Analyze evidence complexity
        # Compute adaptive steps
        # Execute with COT traces
        # Return results with confidence
        
    def _analyze_evidence_complexity(self, evidence: str) -> Dict:
        """Compute complexity metrics for evidence."""
        # Line count, tool variety, finding density
        
    async def _compute_reasoning_steps(self, complexity: Dict) -> int:
        """Dynamic step computation via AdaptiveReasoningEngine."""
        # Min: 8 steps (simple)
        # Max: 32 steps (complex)
        
    def _score_finding_confidence(self, finding: Dict) -> float:
        """COT-based confidence scoring (0-1)."""
        # Evidence count
        # Tool agreement
        # COT verification
```

### 2. Active Learning Module

**File**: `core/active_learning.py`

**Components**:
```python
@dataclass
class LearningState:
    """Track scanner learning progress."""
    evidence_seen: int
    findings_verified: int
    false_positives: int
    reasoning_traces: List[str]
    
@dataclass
class ScanFeedback:
    """Feedback from verification round."""
    finding_id: str
    verified: bool
    confidence_delta: float
    trace: str

class ActiveLearner:
    """Manages learning from scan outcomes."""
    
    def process_feedback(self, feedback: List[ScanFeedback]):
        """Learn from verification results."""
        
    def recommend_next_strategy(self) -> Dict:
        """Suggest refinements based on learning."""
```

### 3. COT Reasoning Integration

**File**: `core/scanner_reasoning.py`

**Features**:
```python
class ScannerReasoning:
    """COT-based reasoning for scanner findings."""
    
    async def validate_finding_with_cot(
        self, finding: Dict, evidence: str, steps: int
    ) -> Dict:
        """Validate finding using chain-of-thought."""
        # Decompose evidence
        # Build reasoning chain
        # Score confidence
        # Return trace
        
    async def reconcile_conflicting_findings(
        self, findings: List[Dict]
    ) -> List[Dict]:
        """Resolve conflicts between tools."""
```

---

## Integration Points

### With Phase 1 (Performance)
- Use SmartCache for evidence caching
- Reduce redundant COT computations
- Track cache effectiveness in metrics

### With Phase 2 (Intelligence)
- Use AdaptiveReasoningEngine directly
- Leverage COT reasoning traces
- Apply confidence scoring

### With Phase 3 (Discovery)
- Use DiscoveryOrchestratorV2 for evidence gathering
- Integrate metrics from discovery phase
- Coordinate reasoning across phases

---

## Implementation Stages

### Stage 1: ScannerAgentV2 Creation
- [ ] Create `agents/scanner_v2.py`
- [ ] Implement complexity analysis
- [ ] Add adaptive step computation
- [ ] Create 10 unit tests

### Stage 2: Active Learning Module
- [ ] Create `core/active_learning.py`
- [ ] Implement LearningState tracking
- [ ] Build feedback processing
- [ ] Create 5 integration tests

### Stage 3: COT Reasoning Integration
- [ ] Create `core/scanner_reasoning.py`
- [ ] Implement COT validation
- [ ] Add confidence scoring
- [ ] Create 8 validation tests

### Stage 4: Execution Signature Protection
- [ ] Update `core/execution_signature.py`
- [ ] Protect v2 files
- [ ] Add integrity checks

### Stage 5: Manual Verification
- [ ] Test on testhtml5.vulnweb.com
- [ ] Monitor metrics
- [ ] Validate performance

---

## Test Plan

### Unit Tests (23 total)

**ScannerAgentV2 Tests** (10):
- Initialization with reasoning engine
- Complexity analysis accuracy
- Adaptive step computation
- COT trace generation
- Confidence scoring
- Finding validation
- Error handling (8 cases)

**Active Learning Tests** (5):
- LearningState updates
- Feedback processing
- Strategy recommendations
- Convergence detection
- Edge cases

**COT Reasoning Tests** (8):
- Finding validation logic
- Confidence thresholds
- Conflict resolution
- Trace generation
- Performance metrics
- Error recovery (2 cases)

### Integration Tests (5)

- End-to-end scanner with reasoning
- Multi-tool finding reconciliation
- Learning feedback loop
- Metric collection
- Execution signature validation

---

## Performance Expectations

### Phase 4 Improvements

| Aspect | Baseline | Phase 4 Target | Improvement |
|--------|----------|----------------|-------------|
| Finding Verification | 70% | 92% | +22% |
| False Positives | 15% | 7% | -53% |
| Reasoning Overhead | - | <200ms | Efficient |
| Learning Convergence | - | <10 rounds | Fast |
| Cache Hit Rate | 40% | 55% | +15% |

---

## Metrics Collection

### Execution Metrics

```
[SCANNER_THINK] Evidence lines: 2500
[COMPLEXITY] Score: 7.2/10 (medium)
[ADAPTIVE_STEPS] Computed: 16 steps
[COT_REASONING] Traces: 12, Time: 145ms
[FINDINGS] Total: 24, Verified: 22 (91.7%)
[CONFIDENCE] Mean: 0.87, Min: 0.62, Max: 0.98
[LEARNING] State updated: verified=22, fp=2
```

---

## File Structure After Phase 4

```
agents/
├─ scanner.py ................. (Original, unchanged)
└─ scanner_v2.py .............. (NEW: Enhanced with reasoning)

core/
├─ advanced_reasoning.py ....... (Phase 2: Existing)
├─ discovery_orchestrator_v2.py (Phase 3: Existing)
├─ active_learning.py ......... (NEW: Learning module)
├─ scanner_reasoning.py ........ (NEW: COT reasoning)
└─ execution_signature.py ...... (MODIFIED: Add v2 protection)

tests/
├─ test_scanner_v2.py ......... (NEW: 10 tests)
├─ test_active_learning.py .... (NEW: 5 tests)
├─ test_scanner_reasoning.py ... (NEW: 8 tests)
└─ test_phase4_integration.py .. (NEW: 5 integration tests)
```

---

## Success Criteria

### Code Quality ✅
- [ ] All type hints complete
- [ ] Docstrings for every method
- [ ] Error handling comprehensive
- [ ] Logging at critical points
- [ ] Test coverage >90%

### Functionality ✅
- [ ] ScannerAgentV2 works with Phase 1/2/3
- [ ] Learning feedback processes
- [ ] COT reasoning integrates
- [ ] Confidence scoring works
- [ ] Execution signatures protected

### Performance ✅
- [ ] Reasoning overhead <200ms
- [ ] Learning convergence <10 rounds
- [ ] Cache hits increase to 55%
- [ ] Finding verification >90%
- [ ] False positives <10%

### Testing ✅
- [ ] 28 unit tests passing
- [ ] 5 integration tests passing
- [ ] 0 regressions (Phase 1-3 tests still passing)
- [ ] Manual verification complete

---

## Next Steps

1. **Now**: Create ScannerAgentV2 structure
2. **Stage 1**: Implement complexity analysis
3. **Stage 2**: Build active learning module
4. **Stage 3**: Integrate COT reasoning
5. **Stage 4**: Protect execution signatures
6. **Stage 5**: Verify on real target

---

**Estimated Duration**: 2-3 hours  
**Complexity**: Medium (building on Phase 1-3)  
**Risk Level**: Low (backward compatible)
