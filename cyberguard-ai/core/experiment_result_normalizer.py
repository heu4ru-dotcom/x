"""
ExperimentResultNormalizer — Standardize experiment outputs.

Phase 11 Rev 3: Converts heterogeneous experiment results (response
differences, error patterns, timing anomalies, status codes) into
uniform ExperimentSignal structures before feeding to LearningEngine.

Ensures the LearningEngine always receives data in a consistent
schema regardless of how the result was produced.
"""

import hashlib
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


# ── Signal Types ───────────────────────────────────────────────────────

class SignalType:
    RESPONSE_INDICATOR = "response_indicator"
    TIMING_ANOMALY = "timing_anomaly"
    STATUS_ANOMALY = "status_anomaly"
    ERROR_PATTERN = "error_pattern"
    CONTENT_DIFF = "content_diff"
    HEADER_ANOMALY = "header_anomaly"
    WAF_BLOCK = "waf_block"


# ── Data Models ────────────────────────────────────────────────────────

@dataclass
class ExperimentSignal:
    """Standardized experiment output signal."""
    signal_id: str
    experiment_id: str
    hypothesis_id: str
    signal_type: str          # from SignalType
    vuln_class: str
    severity: str             # "critical", "high", "medium", "low", "info"
    confidence: float         # 0.0 – 1.0
    evidence_summary: str     # human-readable evidence description
    raw_indicator: str = ""   # raw matched pattern
    payload_used: str = ""
    strategy_used: str = ""
    target_url: str = ""
    parameter: str = ""
    response_code: int = 0
    response_time_ms: float = 0.0
    baseline_diff: float = 0.0  # deviation from baseline (0.0 = no diff)
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: str = ""

    def __post_init__(self):
        if not self.created_at:
            self.created_at = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "signal_id": self.signal_id,
            "experiment_id": self.experiment_id,
            "hypothesis_id": self.hypothesis_id,
            "signal_type": self.signal_type,
            "vuln_class": self.vuln_class,
            "severity": self.severity,
            "confidence": self.confidence,
            "evidence_summary": self.evidence_summary,
            "raw_indicator": self.raw_indicator,
            "payload_used": self.payload_used,
            "strategy_used": self.strategy_used,
            "target_url": self.target_url,
            "parameter": self.parameter,
            "response_code": self.response_code,
            "response_time_ms": self.response_time_ms,
            "baseline_diff": self.baseline_diff,
            "tags": self.tags,
            "metadata": self.metadata,
            "created_at": self.created_at,
        }


@dataclass
class NormalizationReport:
    """Summary of a normalization pass."""
    total_findings: int = 0
    total_anomalies: int = 0
    signals_produced: int = 0
    dropped_empty: int = 0
    signal_type_counts: Dict[str, int] = field(default_factory=dict)


# ── Normalizer ─────────────────────────────────────────────────────────

class ExperimentResultNormalizer:
    """
    Normalize heterogeneous ExperimentResult data into uniform
    ExperimentSignal structures.

    Usage:
        normalizer = ExperimentResultNormalizer()
        signals = normalizer.normalize(experiment_result)
    """

    def __init__(self):
        self._signal_counter = 0

    def normalize(self, result: Any) -> List[ExperimentSignal]:
        """
        Convert a raw ExperimentResult into ExperimentSignal list.

        Processes:
          1. findings → RESPONSE_INDICATOR signals
          2. response_anomalies → STATUS_ANOMALY / ERROR_PATTERN signals
          3. timing data → TIMING_ANOMALY signals (if significant)
        """
        signals: List[ExperimentSignal] = []

        exp_id = getattr(result, "experiment_id", "unknown")
        hyp_id = getattr(result, "hypothesis_id", "unknown")

        # 1. Normalize findings → signals
        for finding in getattr(result, "findings", []):
            signal = self._finding_to_signal(finding, exp_id, hyp_id)
            if signal:
                signals.append(signal)

        # 2. Normalize response anomalies → signals
        for anomaly in getattr(result, "response_anomalies", []):
            signal = self._anomaly_to_signal(anomaly, exp_id, hyp_id)
            if signal:
                signals.append(signal)

        # 3. Infer timing anomaly if duration is abnormal
        duration = getattr(result, "duration_seconds", 0.0)
        payloads_sent = getattr(result, "payloads_sent", 0)
        if payloads_sent > 0 and duration > 0:
            avg_time = (duration / payloads_sent) * 1000  # ms per payload
            if avg_time > 5000:  # > 5 seconds per payload is suspicious
                signals.append(ExperimentSignal(
                    signal_id=self._next_id(exp_id),
                    experiment_id=exp_id,
                    hypothesis_id=hyp_id,
                    signal_type=SignalType.TIMING_ANOMALY,
                    vuln_class=getattr(result, "strategy_used", "unknown").split(":")[0] if ":" in getattr(result, "strategy_used", "") else "unknown",
                    severity="medium",
                    confidence=0.5,
                    evidence_summary=f"Average response time {avg_time:.0f}ms/payload exceeds 5s threshold",
                    response_time_ms=avg_time,
                    tags=["timing", "potential_blind"],
                ))

        logger.debug(
            "Normalized result %s: %d findings + %d anomalies → %d signals",
            exp_id, len(getattr(result, "findings", [])),
            len(getattr(result, "response_anomalies", [])), len(signals),
        )
        return signals

    def normalize_batch(self, results: List[Any]) -> tuple:
        """Normalize multiple results, returning signals and a summary report."""
        all_signals: List[ExperimentSignal] = []
        report = NormalizationReport()

        for result in results:
            report.total_findings += len(getattr(result, "findings", []))
            report.total_anomalies += len(getattr(result, "response_anomalies", []))

            signals = self.normalize(result)
            all_signals.extend(signals)

        report.signals_produced = len(all_signals)
        for s in all_signals:
            report.signal_type_counts[s.signal_type] = report.signal_type_counts.get(s.signal_type, 0) + 1

        return all_signals, report

    # ── Internal ───────────────────────────────────────────────────────

    def _finding_to_signal(self, finding: Dict, exp_id: str, hyp_id: str) -> Optional[ExperimentSignal]:
        """Convert a single finding dict to an ExperimentSignal."""
        evidence = finding.get("evidence", "")
        if not evidence and not finding.get("type"):
            return None

        vuln_class = finding.get("type", "unknown")
        return ExperimentSignal(
            signal_id=self._next_id(exp_id),
            experiment_id=exp_id,
            hypothesis_id=hyp_id,
            signal_type=SignalType.RESPONSE_INDICATOR,
            vuln_class=vuln_class,
            severity=finding.get("severity", "medium"),
            confidence=self._parse_confidence(finding.get("confidence", "medium")),
            evidence_summary=evidence,
            raw_indicator=finding.get("payload", "")[:120],
            payload_used=finding.get("payload", ""),
            strategy_used=finding.get("strategy", ""),
            parameter=finding.get("parameter", ""),
            tags=["finding", vuln_class],
        )

    def _anomaly_to_signal(self, anomaly: Dict, exp_id: str, hyp_id: str) -> Optional[ExperimentSignal]:
        """Convert a response anomaly dict to an ExperimentSignal."""
        anomaly_type = anomaly.get("type", "unknown")
        baseline = anomaly.get("baseline", 0)
        actual = anomaly.get("actual", 0)

        if anomaly_type == "status_anomaly":
            signal_type = SignalType.STATUS_ANOMALY
            evidence = f"Status changed from {baseline} to {actual}"
            severity = "high" if actual >= 500 else "medium"
        else:
            signal_type = SignalType.ERROR_PATTERN
            evidence = f"Anomaly detected: {anomaly_type}"
            severity = "info"

        return ExperimentSignal(
            signal_id=self._next_id(exp_id),
            experiment_id=exp_id,
            hypothesis_id=hyp_id,
            signal_type=signal_type,
            vuln_class="anomaly",
            severity=severity,
            confidence=0.4,
            evidence_summary=evidence,
            response_code=actual if isinstance(actual, int) else 0,
            baseline_diff=abs(actual - baseline) if isinstance(actual, (int, float)) else 0,
            tags=["anomaly", anomaly_type],
        )

    def _next_id(self, prefix: str) -> str:
        self._signal_counter += 1
        raw = f"{prefix}|{self._signal_counter}"
        return f"sig-{hashlib.sha256(raw.encode()).hexdigest()[:10]}"

    def _parse_confidence(self, value: Any) -> float:
        if isinstance(value, (int, float)):
            return float(value)
        mapping = {"high": 0.9, "medium": 0.6, "low": 0.3}
        return mapping.get(str(value).lower(), 0.5)
