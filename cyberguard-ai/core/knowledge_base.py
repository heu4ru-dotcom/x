"""
Cumulative Knowledge Base for CyberGuard-AI
v7.0: Learning system that improves targeting over time

Features:
- Target fingerprinting (domain + server hash)
- Historical scan pattern matching  
- Cumulative finding pattern extraction
- Intelligent scan guidance
"""

import json
import logging
import hashlib
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
import os

logger = logging.getLogger(__name__)


class KnowledgeBase:
    """Cumulative learning system for scan targeting"""
    
    def __init__(self, kb_path: str = "cyberguard_kb.json"):
        self.kb_path = kb_path
        self.data = self._load_kb()
    
    def _load_kb(self) -> Dict[str, Any]:
        """Load KB from disk or initialize empty"""
        
        if not os.path.exists(self.kb_path):
            return {"scan_history": [], "patterns": {}, "metadata": {"version": "7.0"}}
        
        try:
            with open(self.kb_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            logger.warning(f"Failed to load KB from {self.kb_path}: {e}")
            return {"scan_history": [], "patterns": {}, "metadata": {"version": "7.0"}}
    
    def _save_kb(self) -> bool:
        """Persist KB to disk"""
        
        try:
            with open(self.kb_path, "w", encoding="utf-8") as f:
                json.dump(self.data, f, indent=2, ensure_ascii=False)
            logger.info(f"KB saved to {self.kb_path}")
            return True
        except Exception as e:
            logger.error(f"Failed to save KB: {e}")
            return False
    
    @staticmethod
    def get_target_fingerprint(target: str, server_header: str = "") -> str:
        """Create unique fingerprint for target"""
        
        combined = f"{target.lower()}::{server_header.lower()}"
        return hashlib.sha256(combined.encode()).hexdigest()[:16]
    
    def find_similar_targets(self, fingerprint: str, k: int = 5) -> List[Dict]:
        """Find k similar historical scans by fingerprint"""
        
        history = self.data.get("scan_history", [])
        similar = []
        
        for scan in history:
            if scan.get("fingerprint") == fingerprint:
                similar.append(scan)
        
        return similar[:k]
    
    def store_scan_result(
        self,
        target: str,
        findings: List[Dict[str, Any]],
        fingerprint: str,
        duration: float,
        scan_id: str
    ) -> bool:
        """Store scan result and extract patterns"""
        
        scan_record = {
            "scan_id": scan_id,
            "target": target,
            "fingerprint": fingerprint,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "duration_seconds": duration,
            "finding_count": len(findings),
            "findings": findings,
        }
        
        self.data["scan_history"].append(scan_record)
        
        # Keep only most recent 1000 scans
        if len(self.data["scan_history"]) > 1000:
            self.data["scan_history"] = self.data["scan_history"][-1000:]
        
        # Extract patterns
        self._extract_patterns(findings, fingerprint)
        
        return self._save_kb()
    
    def _extract_patterns(self, findings: List[Dict], fingerprint: str) -> None:
        """Extract reusable patterns from validated findings"""
        
        if fingerprint not in self.data["patterns"]:
            self.data["patterns"][fingerprint] = []
        
        for finding in findings:
            if finding.get("validation_status") == "VALIDATED":
                pattern = {
                    "title": finding.get("title"),
                    "severity": finding.get("severity"),
                    "type": finding.get("type"),
                    "extraction_time": datetime.now(timezone.utc).isoformat(),
                }
                self.data["patterns"][fingerprint].append(pattern)
                logger.debug(f"Pattern extracted: {finding.get('title')}")
    
    def get_scanning_guidance(self, fingerprint: str, target: str) -> Dict[str, Any]:
        """Get recommended scan strategy based on history"""
        
        similar_scans = self.find_similar_targets(fingerprint, k=5)
        patterns = self.data["patterns"].get(fingerprint, [])
        
        guidance = {
            "strategy": "standard",
            "similar_targets_count": len(similar_scans),
            "known_patterns": len(patterns),
        }
        
        if similar_scans:
            guidance["strategy"] = "informed"
            avg_duration = sum(s.get("duration_seconds", 0) for s in similar_scans) / len(similar_scans)
            guidance["predicted_duration"] = avg_duration
            guidance["vector_priorities"] = ["static", "dynamic", "protocol"]
            guidance["recommendations"] = [
                f"Similar target found: {s['target']}" for s in similar_scans[:3]
            ]
        
        return guidance
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get KB health statistics"""
        
        history = self.data.get("scan_history", [])
        
        stats = {
            "total_scans": len(history),
            "unique_targets": len(set(s.get("target") for s in history)),
            "total_findings": sum(s.get("finding_count", 0) for s in history),
            "pattern_count": sum(len(p) for p in self.data.get("patterns", {}).values()),
        }
        
        if history:
            durations = [s.get("duration_seconds", 0) for s in history]
            stats["average_duration"] = sum(durations) / len(durations)
            stats["min_duration"] = min(durations)
            stats["max_duration"] = max(durations)
        
        return stats
