"""
Dynamic Reasoning Depth Controller — Phase 2
Single source of truth for latent_steps computation.

Implements:
  - Hybrid complexity estimation (7 factors)
  - Adjusted piecewise-linear step mapping
  - Safe caps (MIN/DEFAULT/MAX) + rate limiting
  - Fail-closed safety for tool failures
  - EXCESSIVE_DISCOVERY_CLAMP for runaway scans
  - Verified-findings-only counting
  - Telemetry logging
"""

import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants — documented caps and weights (v7.0: NO LIMITS for accuracy)
# ---------------------------------------------------------------------------

MIN_STEPS = 20       # Hard floor for safety
DEFAULT_STEPS = 40   # Backward-compatible default
MAX_STEPS = 500      # v7.0: UNLIMITED - accuracy first (was 80)

# Feature flag: Accuracy mode (no limits on reasoning)
ACCURACY_MODE = os.environ.get("CYBERGUARD_ACCURACY_MODE", "true").lower() != "false"
if ACCURACY_MODE:
    MAX_STEPS = 500  # No artificial limits for accuracy

# Feature flag: set CYBERGUARD_MAX_STEPS_100=true to raise ceiling to 100 (deprecated - now always 500)
_MAX_STEPS_100 = os.environ.get("CYBERGUARD_MAX_STEPS_100", "").lower() == "true"
if _MAX_STEPS_100:
    MAX_STEPS = max(MAX_STEPS, 100)  # Already 500, no change

# Rate limiter: steps CAN increase without limit for accuracy (was 20)
MAX_STEP_INCREASE_PER_ITER = 100  # v7.0: No artificial limits

# Feature flag: set CYBERGUARD_DYNAMIC_STEPS_ENABLED=false to disable
DYNAMIC_STEPS_ENABLED = os.environ.get(
    "CYBERGUARD_DYNAMIC_STEPS_ENABLED", "true"
).lower() != "false"

# ---------------------------------------------------------------------------
# Complexity scoring weights
# ---------------------------------------------------------------------------

WEIGHT_TASK_KEYWORDS = 0.20
WEIGHT_EVIDENCE_VOLUME = 0.15
WEIGHT_VERIFIED_FINDINGS = 0.30
WEIGHT_RUNTIME_ANOMALY = 0.10
WEIGHT_DISCOVERY_URLS = 0.15
WEIGHT_TOOL_COUNT = 0.10
WEIGHT_VALIDATOR_REJECT = -0.20  # Penalty

# Keyword sets for task complexity heuristic
_HIGH_COMPLEXITY_KEYWORDS = frozenset({
    "fuzz", "fuzzing", "exploit", "exploitation", "waf", "bypass",
    "brute", "bruteforce", "injection", "sqli", "xss", "rce",
    "privilege", "escalation", "lateral", "pivot",
})

_MEDIUM_COMPLEXITY_KEYWORDS = frozenset({
    "enumerate", "enumeration", "scan", "probe", "fingerprint",
    "discover", "crawl", "spider", "directory",
})

# Anomaly indicators in tool output
_ANOMALY_PATTERNS = [
    re.compile(r"timeout|timed?\s*out", re.IGNORECASE),
    re.compile(r"connection\s+refused", re.IGNORECASE),
    re.compile(r"error|failed|failure", re.IGNORECASE),
    re.compile(r"empty\s+output", re.IGNORECASE),
    re.compile(r"no\s+results?\s+found", re.IGNORECASE),
]

# ---------------------------------------------------------------------------
# Helper Scoring Functions
# ---------------------------------------------------------------------------

def count_verified_findings(evidence_text: str) -> int:
    if not evidence_text: return 0
    pattern = re.compile(r"===\s*VERIFIED.*?===\s*\n(.*?)===\s*END\s*VERIFIED.*?===", re.DOTALL | re.IGNORECASE)
    count = 0
    for match in pattern.finditer(evidence_text):
        block = match.group(1)
        for line in block.splitlines():
            if line.strip().startswith("-"): count += 1
    return count

def _score_task_keywords(task: str) -> float:
    if not task: return 0.0
    words = set(task.lower().split())
    high_hits = len(words & _HIGH_COMPLEXITY_KEYWORDS)
    medium_hits = len(words & _MEDIUM_COMPLEXITY_KEYWORDS)
    if high_hits >= 2: return min(1.0, 0.8 + high_hits * 0.1)
    elif high_hits == 1: return 0.5 + medium_hits * 0.1
    elif medium_hits >= 2: return min(0.6, 0.3 + medium_hits * 0.1)
    elif medium_hits == 1: return 0.3
    return 0.0

def _score_evidence_volume(memory) -> float:
    if memory is None: return 0.0
    text = getattr(memory, "input_context", "")
    if not text: return 0.0
    length = len(text)
    if length < 1000: return 0.0
    elif length < 10000: return 0.1 + (length - 1000) / 9000 * 0.2
    elif length < 100000: return 0.3 + (length - 10000) / 90000 * 0.3
    else: return min(1.0, 0.6 + (length - 100000) / 200000 * 0.4)

def _score_verified_findings(memory) -> float:
    if memory is None: return 0.0
    text = getattr(memory, "input_context", "")
    count = count_verified_findings(text)
    if count == 0: return 0.0
    elif count <= 3: return 0.1 + count * 0.067
    elif count <= 10: return 0.3 + (count - 3) / 7 * 0.3
    else: return min(1.0, 0.6 + (count - 10) / 20 * 0.4)

def _score_runtime_anomaly(memory) -> float:
    if memory is None: return 0.0
    text = getattr(memory, "input_context", "")
    if not text: return 0.0
    anomaly_count = sum(len(p.findall(text)) for p in _ANOMALY_PATTERNS)
    if anomaly_count == 0: return 0.0
    elif anomaly_count <= 3: return 0.1 + anomaly_count * 0.067
    elif anomaly_count <= 10: return 0.3 + (anomaly_count - 3) / 7 * 0.3
    else: return min(1.0, 0.6 + (anomaly_count - 10) / 20 * 0.4)

def _score_discovery_urls(count: int) -> float:
    if count == 0: return 0.0
    if count <= 10: return 0.1 + (count/10.0) * 0.2
    if count <= 50: return 0.3 + ((count-10)/40.0) * 0.4
    return 1.0

def _score_tool_count(count: int) -> float:
    if count <= 1: return 0.0
    if count <= 5: return 0.1 + ((count-1)/4.0) * 0.4
    return 1.0

def _score_validator_reject(count: int) -> float:
    if count == 0: return 0.0
    if count == 1: return 0.5
    return 1.0

def _map_score_to_steps(score: float) -> int:
    if score <= 0.3: return MIN_STEPS
    elif score <= 0.7:
        t = (score - 0.3) / 0.4
        return int(20 + t * 30) # 20 -> 50
    else:
        t = (score - 0.7) / 0.3
        return int(50 + t * 30) # 50 -> 80

# ---------------------------------------------------------------------------
# Main Logic
# ---------------------------------------------------------------------------

@dataclass
class ComplexityResult:
    score: float
    reasons: List[str]
    steps: int
    tool_failure_mode: bool = False
    factor_scores: Dict[str, float] = field(default_factory=dict)

def compute_complexity(
    task: str,
    memory=None,
    iteration: int = 0,
    prev_steps: int = DEFAULT_STEPS,
    agent_name: str = "unknown",
    discovery_url_count: int = 0,
    validator_reject_count: int = 0,
    tool_count_executed: int = 0,
) -> ComplexityResult:
    if not DYNAMIC_STEPS_ENABLED:
        return ComplexityResult(0.0, ["disabled"], DEFAULT_STEPS)

    if memory is not None:
        ec = getattr(memory, "execution_config", {})
        override = ec.get("latent_steps_override")
        if isinstance(override, int):
            return ComplexityResult(0.0, ["override"], max(MIN_STEPS, min(MAX_STEPS, override)))

    # Compute factors
    kw_score = _score_task_keywords(task)
    ev_score = _score_evidence_volume(memory)
    vf_score = _score_verified_findings(memory)
    ra_score = _score_runtime_anomaly(memory)
    du_score = _score_discovery_urls(discovery_url_count)
    tc_score = _score_tool_count(tool_count_executed)
    vr_score = _score_validator_reject(validator_reject_count)

    factor_scores = {
        "task_keywords": kw_score, "evidence_volume": ev_score, "verified_findings": vf_score,
        "runtime_anomaly": ra_score, "discovery_urls": du_score, "tool_count": tc_score, "validator_reject": vr_score
    }

    raw_score = (
        kw_score * WEIGHT_TASK_KEYWORDS +
        ev_score * WEIGHT_EVIDENCE_VOLUME +
        vf_score * WEIGHT_VERIFIED_FINDINGS +
        ra_score * WEIGHT_RUNTIME_ANOMALY +
        du_score * WEIGHT_DISCOVERY_URLS +
        tc_score * WEIGHT_TOOL_COUNT +
        vr_score * WEIGHT_VALIDATOR_REJECT
    )
    raw_score = max(0.0, min(1.0, raw_score))

    reasons = [f"{k}={v:.2f}" for k, v in factor_scores.items() if v > 0]
    if vr_score > 0: reasons.append(f"validator_penalty={vr_score:.2f}")

    # Safety Rule: Discovery Anomaly
    if discovery_url_count > 100:
        reasons.append("EXCESSIVE_DISCOVERY_CLAMP")
        raw_steps = min(40, _map_score_to_steps(raw_score))
    else:
        raw_steps = _map_score_to_steps(raw_score)

    # Fail-closed anomaly safety
    tool_failure_mode = False
    total_pos = raw_score - (ra_score * WEIGHT_RUNTIME_ANOMALY)
    if ra_score * WEIGHT_RUNTIME_ANOMALY > total_pos:
        tool_failure_mode = True
        reasons.append("tool_failure_mode")
        raw_steps = min(DEFAULT_STEPS, raw_steps)

    # Rate limiting
    strong_signal = vf_score >= 0.6 or du_score >= 0.7
    if not strong_signal and raw_steps > prev_steps + MAX_STEP_INCREASE_PER_ITER:
        raw_steps = prev_steps + MAX_STEP_INCREASE_PER_ITER
        reasons.append(f"rate_limited_from={prev_steps}")

    final_steps = max(MIN_STEPS, min(MAX_STEPS, raw_steps))
    logger.info(f"DYNAMIC_STEPS agent={agent_name} score={raw_score:.3f} steps={final_steps} reasons={reasons}")

    return ComplexityResult(raw_score, reasons, final_steps, tool_failure_mode, factor_scores)

def merge_execution_config(prev_memory, new_memory) -> None:
    if prev_memory is None or new_memory is None: return
    prev_ec = getattr(prev_memory, "execution_config", {}) or {}
    new_ec = getattr(new_memory, "execution_config", {}) or {}
    new_memory.execution_config = {**prev_ec, **new_ec}
    if not new_memory.complexity_score and hasattr(prev_memory, "complexity_score"):
        new_memory.complexity_score = prev_memory.complexity_score
    if not getattr(new_memory, "complexity_reason", None) and hasattr(prev_memory, "complexity_reason"):
        new_memory.complexity_reason = prev_memory.complexity_reason

def write_dynamic_steps_snapshot(pack_path: Optional[str], agent_name: str, result: ComplexityResult) -> None:
    if not pack_path or not os.path.isdir(pack_path): return
    import json
    from datetime import datetime, timezone
    logs_dir = os.path.join(pack_path, "logs")
    os.makedirs(logs_dir, exist_ok=True)
    snapshot = {
        "agent": agent_name, "score": round(result.score, 4), "steps": result.steps,
        "reasons": result.reasons, "tool_failure_mode": result.tool_failure_mode,
        "factor_scores": {k: round(v, 4) for k, v in result.factor_scores.items()},
        "ts": datetime.now(timezone.utc).isoformat(),
    }
    filepath = os.path.join(logs_dir, f"dynamic_steps_{agent_name.lower()}.jsonl")
    try:
        with open(filepath, "a", encoding="utf-8") as f:
            f.write(json.dumps(snapshot) + "\n")
    except Exception as e:
        logger.debug(f"Telemetry failed: {e}")
