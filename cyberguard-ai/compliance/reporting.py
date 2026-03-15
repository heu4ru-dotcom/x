"""
Compliance Reporting Module

Generates compliance reports for GDPR, PCI-DSS, CCPA and security auditing.
Binds evidence to findings for audit verification.

Classes:
    ComplianceReporting: Generate compliance reports
"""

from typing import Dict, List, Optional, Any
from dataclasses import dataclass
from datetime import datetime
import json
import logging

logger = logging.getLogger(__name__)


@dataclass
class ComplianceReport:
    """Base compliance report."""
    report_id: str
    report_type: str
    generated_at: str
    compliance_score: float  # 0-100
    findings_count: int
    critical_count: int
    remediation_timeline: str
    
    def to_dict(self) -> Dict:
        """Convert to dictionary."""
        return {
            'report_id': self.report_id,
            'type': self.report_type,
            'generated_at': self.generated_at,
            'compliance_score': self.compliance_score,
            'findings': self.findings_count,
            'critical': self.critical_count,
            'timeline': self.remediation_timeline
        }


@dataclass
class GDPRReport(ComplianceReport):
    """GDPR compliance report.
    
    Checks:
    - Personal data protection
    - Consent management
    - Data subject rights
    - Data breach notification
    """
    data_subjects_count: int = 0
    consent_verified: bool = False
    data_breach_incidents: int = 0
    
    def to_dict(self) -> Dict:
        """Convert to dictionary."""
        d = super().to_dict()
        d.update({
            'data_subjects': self.data_subjects_count,
            'consent_verified': self.consent_verified,
            'breaches': self.data_breach_incidents
        })
        return d


@dataclass
class PCIReport(ComplianceReport):
    """PCI-DSS compliance report.
    
    Checks:
    - Payment data protection
    - Encryption verification
    - Access control
    - Security testing
    """
    payment_data_encrypted: bool = False
    access_controls_verified: bool = False
    security_testing_current: bool = False
    
    def to_dict(self) -> Dict:
        """Convert to dictionary."""
        d = super().to_dict()
        d.update({
            'encryption': self.payment_data_encrypted,
            'access_controls': self.access_controls_verified,
            'testing_current': self.security_testing_current
        })
        return d


class ComplianceReporting:
    """Generate compliance reports and bind evidence.
    
    Attributes:
        evidence_store: Store of linked evidence
        report_counter: Counter for report IDs
    """
    
    def __init__(self):
        """Initialize ComplianceReporting."""
        self.evidence_store: Dict[str, List[Dict]] = {}
        self._report_counter = 0
    
    def _generate_report_id(self) -> str:
        """Generate unique report ID.
        
        Returns:
            Report ID string
        """
        report_id = f"RPT-{self._report_counter:06d}"
        self._report_counter += 1
        return report_id
    
    def bind_evidence(self, finding_id: str, evidence: Dict[str, Any]) -> bool:
        """Bind evidence to a finding for audit trail.
        
        Args:
            finding_id: ID of finding
            evidence: Evidence data (should include source, date, details)
            
        Returns:
            True if binding successful
        """
        try:
            if finding_id not in self.evidence_store:
                self.evidence_store[finding_id] = []
            
            evidence_with_timestamp = {
                **evidence,
                'bound_at': datetime.now().isoformat(),
                'evidence_id': f"EV-{len(self.evidence_store[finding_id]):04d}"
            }
            
            self.evidence_store[finding_id].append(evidence_with_timestamp)
            logger.info(f"Evidence bound to finding {finding_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to bind evidence: {e}")
            return False
    
    def get_evidence_for_finding(self, finding_id: str) -> List[Dict]:
        """Get evidence bound to a finding.
        
        Args:
            finding_id: Finding ID to look up
            
        Returns:
            List of evidence records
        """
        return self.evidence_store.get(finding_id, [])
    
    def generate_gdpr_report(
        self,
        findings: List[Dict],
        data_subjects: int = 0,
        has_consent: bool = True,
        breach_incidents: int = 0
    ) -> GDPRReport:
        """Generate GDPR compliance report.
        
        Args:
            findings: List of security findings
            data_subjects: Number of data subjects (people's data held)
            has_consent: Whether consent was obtained
            breach_incidents: Number of data breaches
            
        Returns:
            GDPRReport instance
        """
        report_id = self._generate_report_id()
        
        # Calculate compliance score
        score = 100.0
        
        # Deduct for breaches
        score -= breach_incidents * 10
        
        # Deduct for missing consent
        if not has_consent:
            score -= 20
        
        # Deduct for findings
        critical_findings = sum(1 for f in findings if f.get('severity') == 'CRITICAL')
        high_findings = sum(1 for f in findings if f.get('severity') == 'HIGH')
        
        score -= critical_findings * 5
        score -= high_findings * 2
        
        # Ensure score is 0-100
        score = max(0, min(100, score))
        
        report = GDPRReport(
            report_id=report_id,
            report_type='GDPR',
            generated_at=datetime.now().isoformat(),
            compliance_score=score,
            findings_count=len(findings),
            critical_count=critical_findings,
            remediation_timeline='30 days for critical, 90 days for high',
            data_subjects_count=data_subjects,
            consent_verified=has_consent,
            data_breach_incidents=breach_incidents
        )
        
        logger.info(f"GDPR report generated: {report_id} (score: {score:.1f})")
        return report
    
    def generate_pci_report(
        self,
        findings: List[Dict],
        has_encryption: bool = True,
        access_controls_ok: bool = True,
        testing_current: bool = True
    ) -> PCIReport:
        """Generate PCI-DSS compliance report.
        
        Args:
            findings: List of security findings
            has_encryption: Whether payment data is encrypted
            access_controls_ok: Whether access controls are verified
            testing_current: Whether security testing is current
            
        Returns:
            PCIReport instance
        """
        report_id = self._generate_report_id()
        
        # Calculate compliance score
        score = 100.0
        
        # Deduct for missing encryption
        if not has_encryption:
            score -= 30
        
        # Deduct for missing access controls
        if not access_controls_ok:
            score -= 25
        
        # Deduct for outdated testing
        if not testing_current:
            score -= 15
        
        # Deduct for findings
        critical_findings = sum(1 for f in findings if f.get('severity') == 'CRITICAL')
        high_findings = sum(1 for f in findings if f.get('severity') == 'HIGH')
        
        score -= critical_findings * 5
        score -= high_findings * 1
        
        # Ensure score is 0-100
        score = max(0, min(100, score))
        
        report = PCIReport(
            report_id=report_id,
            report_type='PCI-DSS',
            generated_at=datetime.now().isoformat(),
            compliance_score=score,
            findings_count=len(findings),
            critical_count=critical_findings,
            remediation_timeline='15 days for critical, 30 days for high',
            payment_data_encrypted=has_encryption,
            access_controls_verified=access_controls_ok,
            security_testing_current=testing_current
        )
        
        logger.info(f"PCI-DSS report generated: {report_id} (score: {score:.1f})")
        return report
    
    def generate_security_report(
        self,
        findings: List[Dict],
        scan_date: Optional[str] = None,
        audit_trail: Optional[Any] = None
    ) -> Dict:
        """Generate security assessment report.
        
        Args:
            findings: List of security findings
            scan_date: Date of security scan
            audit_trail: AuditTrail object for activity log
            
        Returns:
            Security report dictionary
        """
        report_id = self._generate_report_id()
        
        # Classify findings
        critical = sum(1 for f in findings if f.get('severity') == 'CRITICAL')
        high = sum(1 for f in findings if f.get('severity') == 'HIGH')
        medium = sum(1 for f in findings if f.get('severity') == 'MEDIUM')
        low = sum(1 for f in findings if f.get('severity') == 'LOW')
        
        # Calculate overall risk
        risk_score = (critical * 10) + (high * 5) + (medium * 2) + (low * 1)
        
        if risk_score > 50:
            overall_risk = 'CRITICAL'
        elif risk_score > 30:
            overall_risk = 'HIGH'
        elif risk_score > 10:
            overall_risk = 'MEDIUM'
        else:
            overall_risk = 'LOW'
        
        report = {
            'report_id': report_id,
            'report_type': 'SECURITY',
            'generated_at': datetime.now().isoformat(),
            'scan_date': scan_date or datetime.now().isoformat(),
            'findings': {
                'critical': critical,
                'high': high,
                'medium': medium,
                'low': low,
                'total': len(findings)
            },
            'risk_score': risk_score,
            'overall_risk': overall_risk,
            'recommendations': self._generate_recommendations(findings)
        }
        
        # Add audit trail summary if available
        if audit_trail:
            stats = audit_trail.get_statistics()
            report['audit_summary'] = {
                'total_events': stats.get('total_records', 0),
                'success_rate': stats.get('success_count', 0) / max(1, stats.get('total_records', 1))
            }
        
        logger.info(f"Security report generated: {report_id} (risk: {overall_risk})")
        return report
    
    def _generate_recommendations(self, findings: List[Dict]) -> List[str]:
        """Generate recommendations based on findings.
        
        Args:
            findings: List of security findings
            
        Returns:
            List of recommendations
        """
        recommendations = []
        
        # Check for critical findings
        critical = [f for f in findings if f.get('severity') == 'CRITICAL']
        if critical:
            recommendations.append("CRITICAL: Address all critical findings immediately")
        
        # Check for common issues
        finding_types = set(f.get('type', '') for f in findings)
        
        if 'SQL_INJECTION' in finding_types:
            recommendations.append("Implement parameterized queries for database operations")
        
        if 'XSS' in finding_types:
            recommendations.append("Implement input validation and output encoding")
        
        if 'AUTHENTICATION' in finding_types:
            recommendations.append("Enforce strong password policies and MFA")
        
        if 'ENCRYPTION' in finding_types:
            recommendations.append("Enable encryption for data in transit and at rest")
        
        if not recommendations:
            recommendations.append("Continue monitoring for security issues")
        
        return recommendations
    
    def export_report(self, report: Dict) -> str:
        """Export report as JSON.
        
        Args:
            report: Report dictionary
            
        Returns:
            JSON string
        """
        return json.dumps(report, indent=2)


def create_compliance_reporting() -> ComplianceReporting:
    """Factory function to create ComplianceReporting instance.
    
    Returns:
        ComplianceReporting instance
    """
    return ComplianceReporting()
