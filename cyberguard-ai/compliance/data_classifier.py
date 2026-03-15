"""
Data Sensitivity Classification Module

Detects and classifies sensitive data (PII) in text.
Supports GDPR, PCI-DSS, and CCPA compliance requirements.

Classes:
    DataClassifier: Classify and detect sensitive data
    SensitivityLevel: Enum for data sensitivity levels
"""

import re
from enum import IntEnum
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass
import logging

logger = logging.getLogger(__name__)


class SensitivityLevel(IntEnum):
    """Data sensitivity classification levels."""
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    TOP_SECRET = 3


@dataclass
class PII:
    """Personal Identifiable Information detected."""
    pii_type: str
    value: str
    start_pos: int
    end_pos: int
    confidence: float  # 0-1
    
    def to_dict(self) -> Dict:
        """Convert to dictionary."""
        return {
            'type': self.pii_type,
            'value': self.value[:10] + '...' if len(self.value) > 10 else self.value,  # Truncate
            'confidence': self.confidence
        }


@dataclass
class ClassificationResult:
    """Result of data classification."""
    sensitivity_level: SensitivityLevel
    detected_pii: List[PII]
    compliance_tags: List[str]
    requires_encryption: bool
    requires_masking: bool
    
    def to_dict(self) -> Dict:
        """Convert to dictionary."""
        return {
            'level': self.sensitivity_level.name,
            'pii_found': len(self.detected_pii),
            'pii_details': [p.to_dict() for p in self.detected_pii],
            'compliance_tags': self.compliance_tags,
            'requires_encryption': self.requires_encryption,
            'requires_masking': self.requires_masking
        }


class DataClassifier:
    """Classify data sensitivity and detect personal information.
    
    Uses regex patterns to detect common PII types:
    - Email addresses
    - Phone numbers
    - Credit card numbers
    - Social Security numbers
    - API keys
    - Passwords
    - IP addresses
    
    Attributes:
        patterns: Dictionary of PII detection patterns
        classification_rules: Rules for determining sensitivity level
    """
    
    def __init__(self):
        """Initialize DataClassifier with detection patterns."""
        self.patterns = self._init_patterns()
        self.classification_rules = self._init_rules()
    
    def _init_patterns(self) -> Dict[str, Tuple[str, float]]:
        """Initialize PII detection patterns.
        
        Returns:
            Dictionary mapping PII types to (regex, confidence) tuples
        """
        return {
            'EMAIL': (
                r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
                0.95
            ),
            'PHONE': (
                r'\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b',
                0.85
            ),
            'CREDIT_CARD': (
                r'\b(?:\d{4}[-\s]?){3}\d{4}\b',
                0.90
            ),
            'SSN': (
                r'\b\d{3}-\d{2}-\d{4}\b',
                0.98
            ),
            'API_KEY': (
                r'(?:api[_-]?key|apikey)\s*[:=]\s*[\'"]?([a-zA-Z0-9_-]{20,})[\'"]?',
                0.92
            ),
            'PASSWORD': (
                r'(?:password|passwd|pwd)\s*[:=]\s*[\'"]?([^\s\'"]+)[\'"]?',
                0.88
            ),
            'IPV4': (
                r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b',
                0.95
            ),
            'AWS_KEY': (
                r'AKIA[0-9A-Z]{16}',
                0.99
            ),
            'PRIVATE_KEY': (
                r'-----BEGIN (?:RSA|DSA|EC) PRIVATE KEY-----',
                0.99
            ),
            'DATABASE_URL': (
                r'(?:mysql|postgres|mongodb|redis)://[^\s/$.?#].[^\s]*',
                0.90
            )
        }
    
    def _init_rules(self) -> Dict:
        """Initialize classification rules.
        
        Returns:
            Dictionary of classification rules
        """
        return {
            'PUBLIC': {
                'patterns': [],
                'keywords': ['public', 'general', 'non-sensitive'],
                'level': SensitivityLevel.PUBLIC,
                'encryption_required': False
            },
            'INTERNAL': {
                'patterns': ['IPV4'],
                'keywords': ['internal', 'server', 'endpoint'],
                'level': SensitivityLevel.INTERNAL,
                'encryption_required': False
            },
            'CONFIDENTIAL': {
                'patterns': ['EMAIL', 'PHONE', 'DATABASE_URL'],
                'keywords': ['sensitive', 'confidential', 'customer'],
                'level': SensitivityLevel.CONFIDENTIAL,
                'encryption_required': True
            },
            'TOP_SECRET': {
                'patterns': ['CREDIT_CARD', 'SSN', 'API_KEY', 'PASSWORD', 'PRIVATE_KEY', 'AWS_KEY'],
                'keywords': ['secret', 'token', 'credential', 'password'],
                'level': SensitivityLevel.TOP_SECRET,
                'encryption_required': True
            }
        }
    
    def detect_pii(self, data: str) -> List[PII]:
        """Detect personal information in data.
        
        Args:
            data: Text data to analyze
            
        Returns:
            List of detected PII objects
        """
        detected = []
        
        for pii_type, (pattern, confidence) in self.patterns.items():
            matches = re.finditer(pattern, data, re.IGNORECASE)
            
            for match in matches:
                pii = PII(
                    pii_type=pii_type,
                    value=match.group(0),
                    start_pos=match.start(),
                    end_pos=match.end(),
                    confidence=confidence
                )
                detected.append(pii)
                logger.debug(f"Detected {pii_type}: {pii.value[:20]}...")
        
        return detected
    
    def classify(self, data: str) -> ClassificationResult:
        """Classify data sensitivity level.
        
        Args:
            data: Text data to classify
            
        Returns:
            ClassificationResult with sensitivity level and details
        """
        # Detect PII
        detected_pii = self.detect_pii(data)
        
        # Determine sensitivity level
        sensitivity_level = self._determine_sensitivity_level(detected_pii, data)
        
        # Get compliance tags
        compliance_tags = self._get_compliance_tags(detected_pii, sensitivity_level)
        
        # Determine encryption/masking requirements
        requires_encryption = sensitivity_level >= SensitivityLevel.CONFIDENTIAL
        requires_masking = sensitivity_level >= SensitivityLevel.CONFIDENTIAL
        
        result = ClassificationResult(
            sensitivity_level=sensitivity_level,
            detected_pii=detected_pii,
            compliance_tags=compliance_tags,
            requires_encryption=requires_encryption,
            requires_masking=requires_masking
        )
        
        logger.info(f"Data classified as {sensitivity_level.name}")
        return result
    
    def _determine_sensitivity_level(self, pii_list: List[PII], data: str) -> SensitivityLevel:
        """Determine sensitivity level based on detected PII.
        
        Args:
            pii_list: List of detected PII
            data: Original data
            
        Returns:
            Determined SensitivityLevel
        """
        if not pii_list:
            # Check keywords
            if any(kw in data.lower() for kw in self.classification_rules['TOP_SECRET']['keywords']):
                return SensitivityLevel.TOP_SECRET
            elif any(kw in data.lower() for kw in self.classification_rules['CONFIDENTIAL']['keywords']):
                return SensitivityLevel.CONFIDENTIAL
            else:
                return SensitivityLevel.PUBLIC
        
        # Find highest sensitivity PII
        top_secret_types = self.classification_rules['TOP_SECRET']['patterns']
        confidential_types = self.classification_rules['CONFIDENTIAL']['patterns']
        
        for pii in pii_list:
            if pii.pii_type in top_secret_types:
                return SensitivityLevel.TOP_SECRET
            elif pii.pii_type in confidential_types:
                return SensitivityLevel.CONFIDENTIAL
        
        return SensitivityLevel.INTERNAL
    
    def _get_compliance_tags(self, pii_list: List[PII], level: SensitivityLevel) -> List[str]:
        """Get compliance tags for detected data.
        
        Args:
            pii_list: List of detected PII
            level: Sensitivity level
            
        Returns:
            List of compliance tags
        """
        tags = []
        
        pii_types = set(pii.pii_type for pii in pii_list)
        
        # GDPR tags
        if any(t in ['EMAIL', 'PHONE', 'SSN'] for t in pii_types):
            tags.append('GDPR')
        
        # PCI-DSS tags
        if 'CREDIT_CARD' in pii_types:
            tags.append('PCI-DSS')
        
        # CCPA tags
        if level >= SensitivityLevel.CONFIDENTIAL:
            tags.append('CCPA')
        
        if not tags:
            tags.append('GENERAL')
        
        return tags
    
    def mask_sensitive_data(self, data: str) -> str:
        """Mask sensitive data in text.
        
        Args:
            data: Text containing sensitive data
            
        Returns:
            Text with sensitive data masked
        """
        result = data
        detected_pii = self.detect_pii(data)
        
        # Sort by position (reverse to maintain positions)
        detected_pii.sort(key=lambda p: p.start_pos, reverse=True)
        
        for pii in detected_pii:
            # Create mask
            if len(pii.value) <= 4:
                mask = '*' * len(pii.value)
            else:
                # Show first and last character
                mask = pii.value[0] + '*' * (len(pii.value) - 2) + pii.value[-1]
            
            # Replace
            result = result[:pii.start_pos] + mask + result[pii.end_pos:]
        
        logger.debug(f"Masked {len(detected_pii)} PII items")
        return result
    
    def analyze_batch(self, data_list: List[str]) -> Dict[str, ClassificationResult]:
        """Classify multiple data items.
        
        Args:
            data_list: List of data strings to classify
            
        Returns:
            Dictionary mapping data (truncated) to classification results
        """
        results = {}
        
        for i, data in enumerate(data_list):
            key = f"data_{i}_{data[:20].replace(' ', '_')}"
            results[key] = self.classify(data)
        
        return results


def create_data_classifier() -> DataClassifier:
    """Factory function to create DataClassifier instance.
    
    Returns:
        DataClassifier instance
    """
    return DataClassifier()
