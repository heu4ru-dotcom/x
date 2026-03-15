"""
Audit Trail System for CyberGuard-AI
v7.0: Comprehensive decision logging and reproducibility

Every decision is logged with:
- Timestamp
- Agent + phase
- Decision made
- Reasoning + confidence
- Evidence used
- Agent state snapshot
"""

import json
import logging
from typing import Dict, Any, Optional, List
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger(__name__)


class AuditTrail:
    """Maintains complete audit trail of scan decisions"""
    
    def __init__(self, scan_id: str, pack_path: Optional[str] = None):
        self.scan_id = scan_id
        self.pack_path = pack_path
        self.entries = []
        self.audit_file = None
        
        if pack_path:
            audit_dir = Path(pack_path) / "audit"
            audit_dir.mkdir(parents=True, exist_ok=True)
            self.audit_file = audit_dir / f"audit_trail_{scan_id}.jsonl"
    
    def log_decision(
        self,
        phase: str,
        agent: str,
        decision: str,
        reasoning: str,
        confidence: float,
        evidence: Dict[str, Any],
        additional_context: Optional[Dict] = None
    ) -> None:
        """Log a single decision with full context"""
        
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "scan_id": self.scan_id,
            "phase": phase,
            "agent": agent,
            "decision": decision,
            "reasoning": reasoning,
            "confidence": confidence,
            "evidence": evidence,
            "context": additional_context or {},
        }
        
        self.entries.append(entry)
        
        # Append to file for durability
        if self.audit_file:
            try:
                with open(self.audit_file, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            except Exception as e:
                logger.error(f"Failed to write audit trail: {e}")
        
        logger.debug(f"[AUDIT] {phase}/{agent}: {decision[:80]} (confidence={confidence:.2f})")
    
    def log_finding(
        self,
        finding: Dict[str, Any],
        source: str,
        validation_status: str,
        evidence_refs: List[str]
    ) -> None:
        """Log discovery of a security finding"""
        
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "scan_id": self.scan_id,
            "event_type": "finding_discovered",
            "finding": finding,
            "source": source,
            "validation_status": validation_status,
            "evidence_refs": evidence_refs,
        }
        
        self.entries.append(entry)
        
        if self.audit_file:
            try:
                with open(self.audit_file, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            except Exception as e:
                logger.error(f"Failed to write audit finding: {e}")
        
        logger.info(f"[AUDIT] Finding: {finding.get('title', 'unknown')} ({validation_status})")
    
    def log_phase_transition(
        self,
        from_phase: str,
        to_phase: str,
        reason: str,
        metrics: Dict[str, Any]
    ) -> None:
        """Log transition between phases"""
        
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "scan_id": self.scan_id,
            "event_type": "phase_transition",
            "from_phase": from_phase,
            "to_phase": to_phase,
            "reason": reason,
            "metrics": metrics,
        }
        
        self.entries.append(entry)
        
        if self.audit_file:
            try:
                with open(self.audit_file, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            except Exception as e:
                logger.error(f"Failed to write phase transition: {e}")
        
        logger.info(f"[AUDIT] Phase transition: {from_phase} → {to_phase}")
    
    def log_error(
        self,
        phase: str,
        error_type: str,
        error_message: str,
        context: Optional[Dict] = None
    ) -> None:
        """Log error for debugging"""
        
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "scan_id": self.scan_id,
            "event_type": "error",
            "phase": phase,
            "error_type": error_type,
            "error_message": error_message,
            "context": context or {},
        }
        
        self.entries.append(entry)
        
        if self.audit_file:
            try:
                with open(self.audit_file, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            except Exception as e:
                logger.error(f"Failed to write error entry: {e}")
        
        logger.error(f"[AUDIT] Error in {phase}: {error_type}")
    
    def generate_report(self) -> Dict[str, Any]:
        """Generate comprehensive audit report"""
        
        decisions = [e for e in self.entries if e.get("event_type") == "decision"]
        findings = [e for e in self.entries if e.get("event_type") == "finding_discovered"]
        transitions = [e for e in self.entries if e.get("event_type") == "phase_transition"]
        errors = [e for e in self.entries if e.get("event_type") == "error"]
        
        # Calculate confidence statistics
        confidences = [e.get("confidence", 0) for e in decisions if "confidence" in e]
        avg_confidence = sum(confidences) / len(confidences) if confidences else 0
        
        report = {
            "scan_id": self.scan_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "total_entries": len(self.entries),
                "decisions": len(decisions),
                "findings": len(findings),
                "phase_transitions": len(transitions),
                "errors": len(errors),
            },
            "decision_analysis": {
                "count": len(decisions),
                "avg_confidence": avg_confidence,
                "agents_involved": list(set(d.get("agent") for d in decisions if "agent" in d)),
                "phases_involved": list(set(d.get("phase") for d in decisions if "phase" in d)),
            },
            "findings_summary": {
                "total_discovered": len(findings),
                "validated": len([f for f in findings if f.get("validation_status") == "VALIDATED"]),
                "unverified": len([f for f in findings if f.get("validation_status") == "UNVERIFIED"]),
                "rejected": len([f for f in findings if f.get("validation_status") == "REJECTED"]),
            },
            "quality_metrics": {
                "avg_decision_confidence": avg_confidence,
                "error_rate": len(errors) / (len(self.entries) or 1),
                "reproducibility": "HIGH" if len(errors) < 5 else "MEDIUM" if len(errors) < 15 else "LOW",
            },
        }
        
        return report
    
    def save_report(self, output_path: Optional[str] = None) -> None:
        """Save audit report to file"""
        
        if not output_path and self.pack_path:
            output_path = str(Path(self.pack_path) / f"audit_report_{self.scan_id}.json")
        
        if not output_path:
            logger.warning("No output path for audit report")
            return
        
        try:
            report = self.generate_report()
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            logger.info(f"Audit report saved: {output_path}")
        except Exception as e:
            logger.error(f"Failed to save audit report: {e}")
