"""
Compliance and Security Package

Phase 5: Compliance & Security implementation
Provides HMAC signatures, data classification, audit trails, and compliance reporting.
"""

from .execution_signature import (
    ExecutionSignature,
    SignatureMetadata,
    create_execution_signature
)

from .data_classifier import (
    DataClassifier,
    DataClassifier,
    SensitivityLevel,
    PII,
    ClassificationResult,
    create_data_classifier
)

from .audit_trail import (
    AuditTrail,
    AuditRecord,
    ActivityType,
    create_audit_trail
)

from .reporting import (
    ComplianceReporting,
    ComplianceReport,
    GDPRReport,
    PCIReport,
    create_compliance_reporting
)

__all__ = [
    'ExecutionSignature',
    'SignatureMetadata',
    'create_execution_signature',
    'DataClassifier',
    'SensitivityLevel',
    'PII',
    'ClassificationResult',
    'create_data_classifier',
    'AuditTrail',
    'AuditRecord',
    'ActivityType',
    'create_audit_trail',
    'ComplianceReporting',
    'ComplianceReport',
    'GDPRReport',
    'PCIReport',
    'create_compliance_reporting'
]

__version__ = '1.0.0'
__all_classes__ = [
    ExecutionSignature,
    DataClassifier,
    AuditTrail,
    ComplianceReporting
]
