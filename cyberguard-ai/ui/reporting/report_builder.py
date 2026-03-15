"""
Report Builder for CyberGuard-AI.
Aggregates fragmented scan data into a unified SSoT Contract (cg.contract.scan.v2).
"""

import json
import os
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime
from ui.reporting.schema import (
    SecurityReportContractV2, ScanMetadata, Finding, 
    EvidenceReference, EvidenceLocator, CoverageMetrics, ToolExecution
)

logger = logging.getLogger(__name__)

class ReportBuilder:
    """
    Orchestrates the aggregation of scan evidence into a validated v2 contract.
    """
    
    def __init__(self, pack_path: str):
        self.pack_path = pack_path
        self.pack_name = os.path.basename(pack_path)
        
    def build(self) -> SecurityReportContractV2:
        """
        Main entry point to collect data from and build the report object.
        """
        metadata = self._extract_metadata()
        findings = self._extract_findings()
        coverage = self._extract_coverage()
        toolchain = self._extract_toolchain()
        
        # Simple integrity hash for the report (SHA256 of findings string for audit)
        import hashlib
        integrity_str = json.dumps([f.dict() for f in findings], sort_keys=True)
        integrity_hash = hashlib.sha256(integrity_str.encode()).hexdigest()
        
        return SecurityReportContractV2(
            metadata=metadata,
            findings=findings,
            coverage=coverage,
            tool_chain=toolchain,
            integrity_hash=integrity_hash
        )
        
    def _extract_metadata(self) -> ScanMetadata:
        """Collects metadata from scan_result.json."""
        path = os.path.join(self.pack_path, "scan_result.json")
        data = self._load_json(path)
        
        # Risk levels mapping
        risk_score = data.get("risk_score", 0.0)
        risk_level = data.get("risk_level", "Info")
        
        return ScanMetadata(
            scan_id=data.get("scan_id", "Unknown"),
            target=data.get("target", "Unknown"),
            timestamp=data.get("timestamp", datetime.now().isoformat()),
            pack_name=self.pack_name,
            status=data.get("status", "unknown"),
            risk_score=float(risk_score),
            risk_level=risk_level,
            executive_summary=data.get("analysis_text", "Technical assessment summary not available.")
        )
        
    def _extract_findings(self) -> List[Finding]:
        """Collects validated findings from findings.json and maps to Finding objects."""
        path = os.path.join(self.pack_path, "findings.json")
        data = self._load_json(path)
        
        # CyberGuard findings.json wraps findings in a 'claims' key
        raw_claims = data.get("claims", [])
        if not isinstance(raw_claims, list):
            logger.warning(f"Malformed findings in {self.pack_name}: claims is not a list (got {type(raw_claims)})")
            raw_claims = []
            
        final_findings = []
        for raw in raw_claims:
            if not isinstance(raw, dict):
                continue
            try:
                # Handle raw_ref vs raw_refs
                raw_refs = raw.get("raw_refs")
                if not isinstance(raw_refs, list):
                    raw_refs = []
                
                if not raw_refs and raw.get("raw_ref"):
                    raw_refs = [raw.get("raw_ref")]
                
                # Standardize refs
                standard_refs = []
                for r in raw_refs:
                    if not isinstance(r, dict): continue
                    # Parse locator
                    loc = r.get("locator")
                    if not isinstance(loc, dict) and "line_start" in r:
                        loc = {"line_start": r["line_start"], "line_end": r.get("line_end", r["line_start"])}
                    
                    if isinstance(loc, dict):
                        standard_refs.append(EvidenceReference(
                            file=str(r.get("file") or r.get("file_path") or "N/A"),
                            locator=EvidenceLocator(
                                line_start=int(loc.get("line_start", 0)),
                                line_end=int(loc.get("line_end", 0))
                            )
                        ))
                
                # AI Enhancement: if evidence_snippet is missing, use verbatim_quote
                snippet = raw.get("evidence_snippet") or raw.get("verbatim_quote") or "No evidence snippet provided."
                # Truncate to ~300 chars as requested
                snippet = str(snippet)[:300] + ("..." if len(str(snippet)) > 300 else "")
                
                finding = Finding(
                    id=str(raw.get("id") or raw.get("finding_id") or f"FND-{hash(raw.get('title','')) % 10000}"),
                    title=str(raw.get("title", "Untitled Finding")),
                    severity=str(raw.get("severity", "Info")),
                    confidence_label=str(raw.get("confidence_label", "LEAD")),
                    evidence_snippet=snippet,
                    tool=str(raw.get("tool") or raw.get("source") or "unknown"),
                    source_file=str(raw.get("source_file") or raw.get("file_path") or "N/A"),
                    raw_refs=standard_refs,
                    recommendation=str(raw.get("recommendation") or raw.get("remediation") or "Follow standard hardening practices."),
                    impact=str(raw.get("impact") or "Not analyzed."),
                    likelihood=str(raw.get("likelihood") or "N/A"),
                    cve_refs=raw.get("cve_refs", []) if isinstance(raw.get("cve_refs"), list) else []
                )
                final_findings.append(finding)
            except Exception as e:
                logger.error(f"Error mapping finding in {self.pack_name}: {e}")
                continue
                
        return final_findings
        
    def _extract_coverage(self) -> CoverageMetrics:
        """Collects coverage data from multiple fallback locations."""
        traffic_path = os.path.join(self.pack_path, "traffic.json")
        
        # Fallback search order for validator output
        val_paths = [
            os.path.join(self.pack_path, "validator_output.json"),
            os.path.join(self.pack_path, "raw_outputs", "rt5_validator_output.json"),
            os.path.join(self.pack_path, "validator_hardened_output.json")
        ]
        
        traffic = self._load_json(traffic_path)
        
        validator = {}
        for p in val_paths:
            candidate = self._load_json(p)
            if candidate and isinstance(candidate, dict):
                validator = candidate
                break
        
        input_summary = validator.get("input_summary")
        if not isinstance(input_summary, dict):
            input_summary = {}
        
        return CoverageMetrics(
            total_requests=int(traffic.get("total_requests", 0)),
            total_errors=int(traffic.get("total_errors", 0)),
            urls_discovered=int(input_summary.get("urls_discovered", 0)),
            parameters_tested=int(input_summary.get("parameters_tested", 0)),
            sqlmap_status=str(input_summary.get("sqlmap_status", "N/A"))
        )
        
    def _extract_toolchain(self) -> List[ToolExecution]:
        """Collects tool history from scan_state.json."""
        path = os.path.join(self.pack_path, "scan_state.json")
        data = self._load_json(path)
        
        history = data.get("phase_history")
        if not isinstance(history, list):
            return []
            
        tool_executions = []
        phase_starts = {}
        
        for entry in history:
            if not isinstance(entry, dict): continue
            phase = entry.get("phase")
            status = entry.get("status")
            ts_str = entry.get("ts")
            if not (phase and status and ts_str): continue
            
            try:
                ts = datetime.fromisoformat(ts_str.replace('Z', '+00:00'))
                if status == "START":
                    phase_starts[phase] = ts
                elif status == "DONE" and phase in phase_starts:
                    duration = (ts - phase_starts[phase]).total_seconds()
                    tool_executions.append(ToolExecution(
                        tool=str(phase),
                        phase=str(phase),
                        status="COMPLETED",
                        duration_sec=float(duration)
                    ))
            except Exception as e:
                logger.debug(f"Time parsing error in toolchain for {phase}: {e}")
                continue
                
        return tool_executions

    def _load_json(self, path: str) -> Dict[str, Any]:
        """Robustly load JSON from disk, ensuring a dict is always returned where expected."""
        if not os.path.isfile(path):
            return {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                content = json.load(f)
                if isinstance(content, dict):
                    return content
                elif isinstance(content, list):
                    return {"items": content}
                else:
                    logger.error(f"JSON at {path} is not a collection (got {type(content)})")
                    return {}
        except Exception as e:
            logger.error(f"Failed to load/parse JSON at {path}: {e}")
            return {}
