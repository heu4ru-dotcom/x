import time
from dataclasses import dataclass, field
from typing import List, Dict, Any

@dataclass
class AttackCandidate:
    """Promoted attack target for RT3/RT4 execution."""
    candidate_id: str
    endpoint: str
    method: str
    param_name: str
    location: str
    discovery_sources: List[str]
    source_count: int
    evidence_count: int
    confidence: str
    high_priority: bool
    attack_types: List[str]
    preferred_engine: str
    sample_value: str
    priority_score: float

@dataclass
class AttackSignal:
    """Structured signal discovered during active probing."""
    candidate_id: str
    payload: str
    baseline_status: int
    test_status: int = 0
    baseline_len: int = 0
    test_len: int = 0
    baseline_reflected: bool = False
    test_reflected: bool = False
    reflection_found: bool = False
    error_found: bool = False
    signal_type: str = "unknown"
    confidence: float = 0.0
    evidence: str = ""
    timestamp: float = field(default_factory=time.time)
