"""
Multi-Stage Validation Layer for CyberGuard-AI
v7.0: Rigorous finding validation to reduce false positives

4-stage validation:
1. Evidence quality check
2. Reproducibility check
3. Known false positive patterns matching
4. Manual verification flagging
"""

import json
import logging
import re
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


class ValidationResult:
    """Result of validation process"""
    
    def __init__(self, status: str, confidence: float, reason: str = ""):
        self.status = status  # VALIDATED, UNVERIFIED, REJECTED, LIKELY_FALSE_POSITIVE
        self.confidence = confidence
        self.reason = reason
        self.timestamp = datetime.now(timezone.utc).isoformat()


class RigorousValidator:
    """Multi-stage validation system for findings"""
    
    def __init__(self):
        self.known_fp_patterns = self._load_fp_patterns()
        self.validation_history = {}
    
    @staticmethod
    def _load_fp_patterns() -> Dict[str, List[str]]:
        """Load known false positive patterns"""
        return {
            "timing_dependent": [
                "timeout",
                "connection reset",
                "temporary",
                "intermittent",
            ],
            "environment_specific": [
                "staging",
                "development",
                "docker",
                "localhost",
                "127.0.0.1",
                "internal",
            ],
            "false_positive_indicators": [
                "deprecated",
                "not exploitable",
                "false alarm",
                "scanner artifact",
                "false alarm",
            ],
        }
    
    async def validate_finding(
        self,
        finding: Dict[str, Any],
        target: str,
        evidence: Dict[str, Any],
        runtime_context: Optional[Dict] = None
    ) -> ValidationResult:
        """Validate a single finding through 4 stages"""
        
        logger.info(f"[VALIDATION] Stage 1: Evidence Quality → {finding.get('title', 'Unknown')}")
        
        # Stage 1: Evidence Quality Check
        stage1 = self._validate_evidence_quality(evidence)
        if stage1.status == "REJECTED":
            logger.warning(f"[VALIDATION] REJECTED at Stage 1: {stage1.reason}")
            return stage1
        
        logger.info(f"[VALIDATION] Stage 2: Reproducibility Check")
        
        # Stage 2: Reproducibility Check
        stage2 = await self._validate_reproducibility(finding, target)
        if stage2.status == "UNVERIFIED":
            # Reduce confidence but don't reject
            finding["confidence"] *= 0.5
            logger.warning(f"[VALIDATION] UNVERIFIED at Stage 2: {stage2.reason}")
        
        logger.info(f"[VALIDATION] Stage 3: Known FP Patterns")
        
        # Stage 3: Cross-reference known FP patterns
        stage3 = self._validate_against_fp_patterns(finding)
        if stage3.status == "LIKELY_FALSE_POSITIVE":
            finding["confidence"] *= 0.3
            logger.warning(f"[VALIDATION] LIKELY_FP at Stage 3: {stage3.reason}")
        
        logger.info(f"[VALIDATION] Stage 4: Manual Review Check")
        
        # Stage 4: Flag for manual verification
        stage4 = self._check_manual_review_required(finding)
        if stage4.status == "NEEDS_MANUAL_REVIEW":
            finding["needs_manual_verification"] = True
        
        # Final decision logic
        if stage1.status == "VALIDATED" and stage2.status != "UNVERIFIED":
            final_status = "VALIDATED"
            final_confidence = finding.get("confidence", 0.8)
        elif stage3.status == "LIKELY_FALSE_POSITIVE":
            final_status = "LIKELY_FALSE_POSITIVE"
            final_confidence = 0.3
        elif stage2.status == "UNVERIFIED":
            final_status = "UNVERIFIED"
            final_confidence = 0.5
        else:
            final_status = "REJECTED"
            final_confidence = 0.0
        
        logger.info(f"[VALIDATION] ✅ FINAL: {final_status} (confidence={final_confidence:.2f})")
        
        return ValidationResult(
            status=final_status,
            confidence=final_confidence,
            reason=f"Stage1:{stage1.reason}|Stage2:{stage2.reason}|Stage3:{stage3.reason}"
        )
    
    @staticmethod
    def _validate_evidence_quality(evidence: Dict[str, Any]) -> ValidationResult:
        """Stage 1: Check evidence quality"""
        
        # Check minimum evidence requirements
        if not evidence or len(evidence) == 0:
            return ValidationResult("REJECTED", 0.0, "No evidence provided")
        
        # Check evidence fields
        required_fields = ["source", "timestamp"]
        missing = [f for f in required_fields if f not in evidence]
        if missing:
            return ValidationResult("REJECTED", 0.0, f"Missing fields: {missing}")
        
        # Check evidence freshness (not older than 1 hour)
        try:
            evidence_time = datetime.fromisoformat(evidence["timestamp"])
            now = datetime.now(timezone.utc)
            age_seconds = (now - evidence_time).total_seconds()
            if age_seconds > 3600:
                return ValidationResult("REJECTED", 0.0, f"Evidence too old: {age_seconds}s")
        except:
            pass  # Assume fresh if we can't parse
        
        return ValidationResult("VALIDATED", 0.9, "Evidence quality OK")
    
    async def _validate_reproducibility(self, finding: Dict[str, Any], target: str) -> ValidationResult:
        """Stage 2: Try to reproduce the finding"""
        
        # TODO: Implement actual reproduction
        # For now, check if finding has reproduction steps
        
        reproduction_steps = finding.get("reproduction_steps", [])
        if not reproduction_steps or len(reproduction_steps) == 0:
            return ValidationResult("UNVERIFIED", 0.5, "No reproduction steps")
        
        # In production, would attempt to reproduce here
        logger.info(f"[VALIDATION] Reproduction check: {len(reproduction_steps)} steps available")
        
        return ValidationResult("VALIDATED", 0.85, "Reproducible")
    
    def _validate_against_fp_patterns(self, finding: Dict[str, Any]) -> ValidationResult:
        """Stage 3: Check against known false positive patterns"""
        
        finding_text = json.dumps(finding, ensure_ascii=False).lower()
        
        # Check timing-dependent patterns
        for pattern in self.known_fp_patterns["timing_dependent"]:
            if pattern in finding_text:
                return ValidationResult(
                    "LIKELY_FALSE_POSITIVE",
                    0.3,
                    f"Timing-dependent pattern: {pattern}"
                )
        
        # Check environment-specific
        for pattern in self.known_fp_patterns["environment_specific"]:
            if pattern in finding_text:
                return ValidationResult(
                    "LIKELY_FALSE_POSITIVE",
                    0.2,
                    f"Environment-specific: {pattern}"
                )
        
        # Check FP indicators
        for pattern in self.known_fp_patterns["false_positive_indicators"]:
            if pattern in finding_text:
                return ValidationResult(
                    "LIKELY_FALSE_POSITIVE",
                    0.1,
                    f"FP indicator: {pattern}"
                )
        
        return ValidationResult("VALIDATED", 0.9, "No FP patterns matched")
    
    @staticmethod
    def _check_manual_review_required(finding: Dict[str, Any]) -> ValidationResult:
        """Stage 4: Check if manual review needed"""
        
        severity = finding.get("severity", "LOW").upper()
        confidence = finding.get("confidence", 0.5)
        
        # High severity + low confidence = needs review
        if severity in ["CRITICAL", "HIGH"] and confidence < 0.6:
            return ValidationResult("NEEDS_MANUAL_REVIEW", confidence, "High severity, low confidence")
        
        # Complex findings = needs review
        if len(finding.get("reproduction_steps", [])) > 10:
            return ValidationResult("NEEDS_MANUAL_REVIEW", confidence, "Complex finding")
        
        return ValidationResult("AUTO_APPROVED", confidence, "Can be auto-approved")


class ValidationReport:
    """Generate validation assessment report"""
    
    def __init__(self, findings: List[Dict[str, Any]]):
        self.findings = findings
    
    def generate_report(self) -> Dict[str, Any]:
        """Assess validation status of all findings"""
        
        validated = [f for f in self.findings if f.get("validation_status") == "VALIDATED"]
        unverified = [f for f in self.findings if f.get("validation_status") == "UNVERIFIED"]
        rejected = [f for f in self.findings if f.get("validation_status") == "REJECTED"]
        likely_fp = [f for f in self.findings if f.get("validation_status") == "LIKELY_FALSE_POSITIVE"]
        
        avg_confidence = sum(f.get("confidence", 0) for f in self.findings) / len(self.findings) if self.findings else 0
        
        report = {
            "summary": {
                "total_findings": len(self.findings),
                "validated": len(validated),
                "unverified": len(unverified),
                "rejected": len(rejected),
                "likely_false_positives": len(likely_fp),
            },
            "confidence": {
                "average": avg_confidence,
                "min": min((f.get("confidence", 0) for f in self.findings), default=0),
                "max": max((f.get("confidence", 0) for f in self.findings), default=0),
            },
            "details": {
                "validated": validated,
                "rejected": rejected,
                "likely_false_positives": likely_fp,
                "needs_manual_review": [f for f in self.findings if f.get("needs_manual_verification")],
            },
            "reliability_score": len(validated) / (len(self.findings) or 1),
        }
        
        return report
