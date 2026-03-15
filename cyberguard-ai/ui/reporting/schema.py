"""
Strict Data Contract for CyberGuard-AI Reporting (cg.contract.scan.v2).
Enforces Single Source of Truth (SSoT) for audit-ready reports.
"""

from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field, validator
from datetime import datetime

class EvidenceLocator(BaseModel):
    line_start: int
    line_end: int

class EvidenceReference(BaseModel):
    file: str
    locator: EvidenceLocator

class Finding(BaseModel):
    id: str
    title: str
    severity: str = Field(pattern="^(Critical|High|Medium|Low|Info)$")
    confidence_label: str = Field(pattern="^(CONFIRMED|LIKELY|LEAD)$")
    evidence_snippet: str
    tool: str
    source_file: str
    raw_refs: List[EvidenceReference]
    recommendation: Optional[str] = "Follow standard hardening practices."
    impact: Optional[str] = None
    likelihood: Optional[str] = None
    cve_refs: List[str] = []
    
    @validator('severity', pre=True)
    def title_case_severity(cls, v):
        return v.title() if isinstance(v, str) else v

class ToolExecution(BaseModel):
    tool: str
    phase: str
    status: str
    duration_sec: float
    exit_code: int = 0

class CoverageMetrics(BaseModel):
    total_requests: int = 0
    total_errors: int = 0
    urls_discovered: int = 0
    parameters_tested: int = 0
    sqlmap_status: str = "N/A"

class ScanMetadata(BaseModel):
    scan_id: str
    target: str
    timestamp: datetime
    pack_name: str
    status: str
    risk_score: float = 0.0
    risk_level: str = "Info"
    executive_summary: str = "Technical assessment in progress."

class SecurityReportContractV2(BaseModel):
    contract_version: str = "cg.contract.scan.v2"
    metadata: ScanMetadata
    findings: List[Finding]
    coverage: CoverageMetrics
    tool_chain: List[ToolExecution]
    integrity_hash: str
