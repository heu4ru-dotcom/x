"""
Phase 5: Compliance & Security Test Suite

Comprehensive tests for:
- ExecutionSignature (HMAC signing)
- DataClassifier (PII detection)
- AuditTrail (activity logging)
- ComplianceReporting (compliance reports)

15 tests total with 100% coverage target
"""

import pytest
import json
import tempfile
import os
from pathlib import Path
from datetime import datetime, timedelta

# Import Phase 5 components
from compliance import (
    ExecutionSignature,
    DataClassifier,
    SensitivityLevel,
    AuditTrail,
    ActivityType,
    ComplianceReporting,
    create_execution_signature,
    create_data_classifier,
    create_audit_trail,
    create_compliance_reporting
)


# ============================================================================
# FIXTURES
# ============================================================================

@pytest.fixture
def temp_key_path():
    """Create temporary key path."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield os.path.join(tmpdir, "hmac.key")


@pytest.fixture
def execution_signature(temp_key_path):
    """Create ExecutionSignature instance."""
    return ExecutionSignature(key_path=temp_key_path, auto_create=True)


@pytest.fixture
def data_classifier():
    """Create DataClassifier instance."""
    return create_data_classifier()


@pytest.fixture
def audit_trail():
    """Create AuditTrail instance."""
    return create_audit_trail()


@pytest.fixture
def compliance_reporting():
    """Create ComplianceReporting instance."""
    return create_compliance_reporting()


# ============================================================================
# EXECUTION SIGNATURE TESTS (5 tests)
# ============================================================================

class TestExecutionSignature:
    """Tests for ExecutionSignature component."""
    
    def test_signature_creation(self, execution_signature, tmp_path):
        """Test creating HMAC signature for a file."""
        # Create test file
        test_file = tmp_path / "test.txt"
        test_file.write_text("test content")
        
        # Sign file
        signature, metadata = execution_signature.sign_file(str(test_file))
        
        # Verify
        assert signature is not None
        assert len(signature) == 64  # SHA256 hex = 64 chars
        assert metadata.file_path == str(test_file)
        assert metadata.signature == signature
    
    def test_signature_verification(self, execution_signature, tmp_path):
        """Test verifying file integrity with signature."""
        # Create test file
        test_file = tmp_path / "test.txt"
        test_file.write_text("test content")
        
        # Sign and verify
        signature, _ = execution_signature.sign_file(str(test_file))
        is_valid = execution_signature.verify_file(str(test_file), signature)
        
        assert is_valid is True
    
    def test_tampered_file_detection(self, execution_signature, tmp_path):
        """Test detection of tampered files."""
        # Create test file
        test_file = tmp_path / "test.txt"
        test_file.write_text("test content")
        
        # Sign
        signature, _ = execution_signature.sign_file(str(test_file))
        
        # Tamper with file
        test_file.write_text("modified content")
        
        # Verification should fail
        is_valid = execution_signature.verify_file(str(test_file), signature)
        assert is_valid is False
    
    def test_key_management(self, execution_signature, temp_key_path):
        """Test HMAC key management and rotation."""
        # Get initial key version
        initial_version = execution_signature.key_version
        
        # Rotate key
        backup_path = execution_signature.rotate_key()
        
        # Verify rotation
        assert execution_signature.key_version == initial_version + 1
        assert os.path.exists(backup_path)
    
    def test_signature_factory(self, temp_key_path):
        """Test ExecutionSignature factory function."""
        sig = create_execution_signature(key_path=temp_key_path)
        
        assert sig is not None
        assert isinstance(sig, ExecutionSignature)


# ============================================================================
# DATA CLASSIFIER TESTS (5 tests)
# ============================================================================

class TestDataClassifier:
    """Tests for DataClassifier component."""
    
    def test_email_detection(self, data_classifier):
        """Test email address detection."""
        data = "Contact us at support@example.com for help"
        pii_list = data_classifier.detect_pii(data)
        
        assert len(pii_list) > 0
        assert any(p.pii_type == 'EMAIL' for p in pii_list)
    
    def test_phone_number_detection(self, data_classifier):
        """Test phone number detection."""
        data = "Call us at (555) 123-4567 today"
        pii_list = data_classifier.detect_pii(data)
        
        assert len(pii_list) > 0
        assert any(p.pii_type == 'PHONE' for p in pii_list)
    
    def test_credit_card_detection(self, data_classifier):
        """Test credit card number detection."""
        data = "Card number: 4532-1234-5678-9010"
        pii_list = data_classifier.detect_pii(data)
        
        assert len(pii_list) > 0
        assert any(p.pii_type == 'CREDIT_CARD' for p in pii_list)
    
    def test_classification_levels(self, data_classifier):
        """Test data sensitivity classification."""
        # Public data
        result1 = data_classifier.classify("This is public information")
        assert result1.sensitivity_level in [SensitivityLevel.PUBLIC, SensitivityLevel.INTERNAL]
        
        # Confidential data (email)
        result2 = data_classifier.classify("Email: user@company.com")
        assert result2.sensitivity_level >= SensitivityLevel.CONFIDENTIAL
        
        # Top secret data (credit card)
        result3 = data_classifier.classify("Card: 4532-1234-5678-9010")
        assert result3.sensitivity_level == SensitivityLevel.TOP_SECRET
    
    def test_sensitive_data_masking(self, data_classifier):
        """Test sensitive data masking."""
        original = "Email: john@example.com and phone: (555) 123-4567"
        masked = data_classifier.mask_sensitive_data(original)
        
        # Masked should not contain original sensitive values
        assert "@example.com" not in masked
        assert "(555)" not in masked
        assert "*" in masked  # Should contain mask characters


# ============================================================================
# AUDIT TRAIL TESTS (2 tests)
# ============================================================================

class TestAuditTrail:
    """Tests for AuditTrail component."""
    
    def test_activity_logging(self, audit_trail):
        """Test logging activities to audit trail."""
        # Log activities
        record_id1 = audit_trail.log_activity(
            user_id="user1",
            activity_type=ActivityType.SCAN_STARTED,
            details={'target': 'example.com'},
            status='SUCCESS',
            risk_level='LOW'
        )
        
        record_id2 = audit_trail.log_activity(
            user_id="user1",
            activity_type=ActivityType.FINDING_DISCOVERED,
            details={'finding': 'SQL Injection', 'severity': 'HIGH'},
            status='SUCCESS',
            risk_level='HIGH'
        )
        
        # Verify records exist
        assert record_id1 is not None
        assert record_id2 is not None
        assert len(audit_trail.records) == 2
        
        # Verify integrity
        assert audit_trail.verify_integrity() is True
    
    def test_chain_of_custody_integrity(self, audit_trail):
        """Test chain of custody for audit records."""
        # Log multiple activities
        record_id1 = audit_trail.log_activity(
            user_id="admin",
            activity_type=ActivityType.SCAN_STARTED,
            details={'target': 'test.com'}
        )
        
        record_id2 = audit_trail.log_activity(
            user_id="admin",
            activity_type=ActivityType.FINDING_DISCOVERED,
            details={'severity': 'CRITICAL'}
        )
        
        record_id3 = audit_trail.log_activity(
            user_id="admin",
            activity_type=ActivityType.ACTION_APPROVED,
            details={'approval': 'remediation'}
        )
        
        # Get chain of custody
        chain = audit_trail.get_chain_of_custody(record_id3)
        
        # Verify chain
        assert len(chain) == 3
        assert chain[0].record_id == record_id1
        assert chain[-1].record_id == record_id3


# ============================================================================
# COMPLIANCE REPORTING TESTS (3 tests)
# ============================================================================

class TestComplianceReporting:
    """Tests for ComplianceReporting component."""
    
    def test_gdpr_report_generation(self, compliance_reporting):
        """Test GDPR compliance report generation."""
        # Sample findings
        findings = [
            {'severity': 'CRITICAL', 'type': 'ENCRYPTION'},
            {'severity': 'HIGH', 'type': 'AUTHENTICATION'}
        ]
        
        # Generate report
        report = compliance_reporting.generate_gdpr_report(
            findings=findings,
            data_subjects=1000,
            has_consent=True,
            breach_incidents=0
        )
        
        # Verify
        assert report is not None
        assert report.report_type == 'GDPR'
        assert report.compliance_score >= 0
        assert report.compliance_score <= 100
        assert report.data_subjects_count == 1000
    
    def test_pci_report_generation(self, compliance_reporting):
        """Test PCI-DSS compliance report generation."""
        findings = [
            {'severity': 'CRITICAL', 'type': 'ENCRYPTION'},
            {'severity': 'HIGH', 'type': 'ACCESS_CONTROL'}
        ]
        
        report = compliance_reporting.generate_pci_report(
            findings=findings,
            has_encryption=True,
            access_controls_ok=True,
            testing_current=True
        )
        
        assert report is not None
        assert report.report_type == 'PCI-DSS'
        assert report.compliance_score >= 70  # Should be decent with good controls
    
    def test_evidence_binding(self, compliance_reporting, audit_trail):
        """Test binding evidence to findings."""
        # Create finding and evidence
        finding_id = "FIND-001"
        evidence = {
            'source': 'scan_results',
            'details': 'SQL injection vulnerability found',
            'severity': 'CRITICAL'
        }
        
        # Bind evidence
        success = compliance_reporting.bind_evidence(finding_id, evidence)
        assert success is True
        
        # Retrieve evidence
        retrieved = compliance_reporting.get_evidence_for_finding(finding_id)
        assert len(retrieved) == 1
        assert retrieved[0]['source'] == 'scan_results'


# ============================================================================
# INTEGRATION TESTS (Phase 5 + Phase 4)
# ============================================================================

class TestPhase5Integration:
    """Integration tests for Phase 5 components."""
    
    def test_phase5_complete_workflow(
        self,
        execution_signature,
        data_classifier,
        audit_trail,
        compliance_reporting,
        tmp_path
    ):
        """Test complete Phase 5 compliance workflow."""
        # 1. Sign a report file
        report_file = tmp_path / "compliance_report.json"
        report_file.write_text(json.dumps({'compliance': 'data'}))
        
        signature, _ = execution_signature.sign_file(str(report_file))
        
        # 2. Classify data in the report
        report_data = "User email: user@company.com, Card: 4532-1234-5678-9010"
        classification = data_classifier.classify(report_data)
        
        # 3. Log the compliance action
        record_id = audit_trail.log_activity(
            user_id="compliance_officer",
            activity_type=ActivityType.COMPLIANCE_CHECK,
            details={
                'classification_level': classification.sensitivity_level.name,
                'file_signed': True
            },
            risk_level='MEDIUM'
        )
        
        # 4. Generate compliance report
        findings = [
            {'severity': 'HIGH', 'type': 'ENCRYPTION'}
        ]
        
        gdpr_report = compliance_reporting.generate_gdpr_report(
            findings=findings,
            data_subjects=500,
            has_consent=True
        )
        
        # 5. Bind evidence
        compliance_reporting.bind_evidence(
            'GDPR-CHECK-001',
            {'audit_record': record_id, 'report_id': gdpr_report.report_id}
        )
        
        # Verify all systems working
        assert signature is not None
        assert classification.sensitivity_level >= SensitivityLevel.CONFIDENTIAL  # CREDIT_CARD makes it at least CONFIDENTIAL
        assert len(audit_trail.records) == 1
        assert gdpr_report.compliance_score >= 0
        assert len(compliance_reporting.evidence_store) > 0


# ============================================================================
# FACTORY FUNCTION TESTS
# ============================================================================

class TestFactoryFunctions:
    """Test factory functions for all components."""
    
    def test_all_factories(self, temp_key_path):
        """Test all factory functions."""
        sig = create_execution_signature(temp_key_path)
        assert isinstance(sig, ExecutionSignature)
        
        classifier = create_data_classifier()
        assert isinstance(classifier, DataClassifier)
        
        trail = create_audit_trail()
        assert isinstance(trail, AuditTrail)
        
        reporting = create_compliance_reporting()
        assert isinstance(reporting, ComplianceReporting)


# ============================================================================
# RUN TESTS
# ============================================================================

if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
