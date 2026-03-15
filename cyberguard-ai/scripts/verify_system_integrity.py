import os
import sys
import json
import logging
import argparse
from pathlib import Path
from datetime import datetime
from typing import Dict, Any, List, Optional, Tuple

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger(__name__)

class ArtifactVerifier:
    def __init__(self, pack_path: str):
        self.pack_path = Path(pack_path)
        self.raw_outputs = self.pack_path / "raw_outputs"
        self.results = {
            "existence": {},
            "schema": {},
            "consistency": {},
            "health_score": 100,
            "status": "HEALTHY"
        }
        
    def audit(self):
        """Perform three-level audit: existence, schema, consistency."""
        if not self.pack_path.exists():
            logger.error(f"Pack path does not exist: {self.pack_path}")
            return None
            
        logger.info(f"Starting System Integrity Audit for: {self.pack_path.name}")
        
        # 1. Existence Audit
        self._check_existence()
        
        # 2. Schema Audit
        findings = self._check_schema()
        
        # 3. Consistency Audit
        self._check_consistency(findings)
        
        # Final Summary
        self._finalize_status()
        return self.results

    def _check_existence(self):
        """Level 1: Existence Audit"""
        required = [
            ("findings.json", self.pack_path / "findings.json"),
            ("report_final.md", self.pack_path / "report_final.md"),
            ("scan_state.json", self.pack_path / "scan_state.json"),
        ]
        
        # Collect findings to check conditional requirements
        findings_exist = (self.pack_path / "findings.json").exists()
        findings_count = 0
        if findings_exist:
            try:
                with open(self.pack_path / "findings.json", 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    findings_count = len(data.get("claims", []))
            except:
                pass

        if findings_count > 0:
            logger.info(f"Reportable findings detected ({findings_count}), checking conditional artifacts...")
            required.extend([
                ("report_consistency_check.json", self.pack_path / "report_consistency_check.json"),
                ("reportability_diagnostics.json", self.pack_path / "reportability_diagnostics.json"),
                ("discovery_pipeline_metrics.json", self.raw_outputs / "discovery_pipeline_metrics.json"),
            ])
        
        expected = [
            ("rt5_validator_output.json", self.pack_path / "validator_output.json"),
            ("vulnerability_intelligence.json", self.pack_path / "vulnerability_intelligence.json"),
            ("attack_surface_graph.json", self.pack_path / "attack_surface_graph.json"),
            ("traffic_budget.json", self.pack_path / "traffic_budget.json"),
        ]
        
        for name, path in required:
            exists = path.exists()
            self.results["existence"][name] = "EXISTS" if exists else "MISSING"
            if not exists:
                logger.error(f"CRITICAL ARTIFACT MISSING: {name}")
                self.results["health_score"] -= 20
        
        for name, path in expected:
            exists = path.exists()
            self.results["existence"][name] = "EXISTS" if exists else "NOT_PRESENT_OPTIONAL"

    def _check_schema(self) -> Optional[List[Dict[str, Any]]]:
        """Level 2: Parse/Schema Audit"""
        findings_path = self.pack_path / "findings.json"
        findings = None
        
        if findings_path.exists():
            try:
                with open(findings_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    findings = data.get("claims", [])
                    self.results["schema"]["findings.json"] = "VALID_SCHEMA"
            except Exception as e:
                logger.error(f"SCHEMA FAILURE: findings.json is malformed: {e}")
                self.results["schema"]["findings.json"] = f"INVALID: {str(e)}"
                self.results["health_score"] -= 15
        
        # Check reportability_diagnostics.json
        diag_path = self.pack_path / "reportability_diagnostics.json"
        if diag_path.exists():
            try:
                with open(diag_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    required_keys = ["policy_snapshot", "decision_diagnostics", "summary_counts"]
                    missing = [k for k in required_keys if k not in data]
                    if missing:
                        self.results["schema"]["reportability_diagnostics.json"] = f"MISSING_KEYS: {missing}"
                        self.results["health_score"] -= 10
                    else:
                        self.results["schema"]["reportability_diagnostics.json"] = "VALID_SCHEMA"
            except Exception as e:
                self.results["schema"]["reportability_diagnostics.json"] = f"INVALID: {str(e)}"
                self.results["health_score"] -= 10
                
        return findings

    def _check_consistency(self, findings: Optional[List[Dict[str, Any]]]):
        """Level 3: Logical Consistency Audit"""
        if not findings:
            return
            
        # 1. Check report_consistency_check.json logic
        cons_path = self.pack_path / "report_consistency_check.json"
        if cons_path.exists():
            try:
                with open(cons_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    match_status = data.get("match_status", False)
                    reportable_count = data.get("reportable_findings_count", 0)
                    
                    if not match_status:
                        logger.warning("LOGICAL INCONSISTENCY: report_consistency_check.json reports mismatch_status=false")
                        self.results["consistency"]["report_match"] = "MISMATCH"
                        self.results["health_score"] -= 15
                    elif reportable_count != len(findings):
                        logger.error(f"LOGICAL INCONSISTENCY: reportable_count ({reportable_count}) != findings.json count ({len(findings)})")
                        self.results["consistency"]["count_sync"] = "OUT_OF_SYNC"
                        self.results["health_score"] -= 15
                    else:
                        self.results["consistency"]["report_match"] = "CONSISTENT"
            except:
                pass

        # 2. Check diagnostic counts sync
        diag_path = self.pack_path / "reportability_diagnostics.json"
        if diag_path.exists():
            try:
                with open(diag_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    counts = data.get("summary_counts", {})
                    if counts.get("reportable_count") != len(findings):
                        logger.error("LOGICAL INCONSISTENCY: reportability_diagnostics.json count mismatch")
                        self.results["consistency"]["diagnostic_sync"] = "OUT_OF_SYNC"
                        self.results["health_score"] -= 10
            except:
                pass

    def _finalize_status(self):
        """Derived health status"""
        score = self.results["health_score"]
        if score >= 90: self.results["status"] = "HEALTHY"
        elif score >= 70: self.results["status"] = "DEGRADED"
        else: self.results["status"] = "UNHEALTHY"
        
        logger.info("-" * 40)
        logger.info(f"AUDIT COMPLETE: Status={self.results['status']} (Score={score}/100)")
        logger.info("-" * 40)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CyberGuard-AI System Integrity Verifier")
    parser.add_argument("--pack", required=True, help="Path to evidence pack directory")
    args = parser.parse_args()
    
    verifier = ArtifactVerifier(args.pack)
    audit_results = verifier.audit()
    
    if audit_results:
        # Print summary table-like structure
        print("\n--- Integrity Summary ---")
        for section in ["existence", "schema", "consistency"]:
            print(f"\n[{section.upper()}]")
            for k, v in audit_results[section].items():
                print(f"  {k:35} : {v}")
        
        if audit_results["status"] != "HEALTHY":
            sys.exit(1)
    else:
        sys.exit(2)
