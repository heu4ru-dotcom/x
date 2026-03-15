"""
Audit Trail System Module

Implements immutable activity logging for compliance and security auditing.
Maintains chain of custody for all actions.

Classes:
    AuditTrail: Immutable activity logging system
    AuditRecord: Single audit record
"""

import json
import hashlib
from datetime import datetime
from typing import List, Dict, Optional, Any
from dataclasses import dataclass, asdict, field
from enum import Enum
import logging

logger = logging.getLogger(__name__)


class ActivityType(str, Enum):
    """Types of auditable activities."""
    SCAN_STARTED = "SCAN_STARTED"
    SCAN_COMPLETED = "SCAN_COMPLETED"
    FINDING_DISCOVERED = "FINDING_DISCOVERED"
    FINDING_VERIFIED = "FINDING_VERIFIED"
    FINDING_RESOLVED = "FINDING_RESOLVED"
    ACTION_APPROVED = "ACTION_APPROVED"
    ACTION_REJECTED = "ACTION_REJECTED"
    REPORT_GENERATED = "REPORT_GENERATED"
    SIGNATURE_VERIFIED = "SIGNATURE_VERIFIED"
    SIGNATURE_FAILED = "SIGNATURE_FAILED"
    DATA_CLASSIFIED = "DATA_CLASSIFIED"
    SYSTEM_ALERT = "SYSTEM_ALERT"
    USER_LOGIN = "USER_LOGIN"
    USER_LOGOUT = "USER_LOGOUT"
    POLICY_CHANGED = "POLICY_CHANGED"
    COMPLIANCE_CHECK = "COMPLIANCE_CHECK"


@dataclass
class AuditRecord:
    """Single audit trail record.
    
    Attributes:
        record_id: Unique identifier for this record
        timestamp: When the activity occurred
        user_id: Who performed the activity
        activity_type: Type of activity
        details: Additional details about the activity
        status: Success/Failure
        risk_level: Risk level (LOW, MEDIUM, HIGH, CRITICAL)
        previous_hash: Hash of previous record (chain of custody)
        record_hash: Hash of this record (for integrity)
    """
    record_id: str
    timestamp: str
    user_id: str
    activity_type: str
    details: Dict[str, Any]
    status: str  # 'SUCCESS', 'FAILURE'
    risk_level: str  # 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
    previous_hash: str = ""
    record_hash: str = field(default="", init=False)
    
    def to_dict(self) -> Dict:
        """Convert to dictionary."""
        d = asdict(self)
        return d
    
    def calculate_hash(self) -> str:
        """Calculate hash for this record.
        
        Returns:
            SHA256 hash of record
        """
        # Create hash input (excluding record_hash)
        hash_input = f"{self.record_id}{self.timestamp}{self.user_id}" \
                    f"{self.activity_type}{json.dumps(self.details)}" \
                    f"{self.status}{self.risk_level}{self.previous_hash}"
        
        return hashlib.sha256(hash_input.encode()).hexdigest()


class AuditTrail:
    """Immutable activity logging system for compliance auditing.
    
    Features:
    - Immutable activity log (cannot modify past records)
    - Chain of custody via hash chain
    - Classification of activities by type and risk
    - Query and analysis capabilities
    
    Attributes:
        records: List of audit records
        activity_index: Index for faster queries
    """
    
    def __init__(self):
        """Initialize AuditTrail."""
        self.records: List[AuditRecord] = []
        self.activity_index: Dict[str, List[int]] = {}
        self._record_counter = 0
    
    def log_activity(
        self,
        user_id: str,
        activity_type: str,
        details: Optional[Dict[str, Any]] = None,
        status: str = "SUCCESS",
        risk_level: str = "LOW"
    ) -> str:
        """Log an activity to the audit trail.
        
        Args:
            user_id: Identifier of user performing action
            activity_type: Type of activity (ActivityType enum value)
            details: Additional details about activity
            status: 'SUCCESS' or 'FAILURE'
            risk_level: 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
            
        Returns:
            Record ID of the logged activity
        """
        if details is None:
            details = {}
        
        # Generate record ID
        record_id = f"AUD-{self._record_counter:06d}"
        self._record_counter += 1
        
        # Get previous hash
        previous_hash = ""
        if self.records:
            previous_hash = self.records[-1].record_hash
        
        # Create record
        record = AuditRecord(
            record_id=record_id,
            timestamp=datetime.now().isoformat(),
            user_id=user_id,
            activity_type=activity_type,
            details=details,
            status=status,
            risk_level=risk_level,
            previous_hash=previous_hash
        )
        
        # Calculate hash
        record.record_hash = record.calculate_hash()
        
        # Add to trail
        self.records.append(record)
        
        # Update index
        if activity_type not in self.activity_index:
            self.activity_index[activity_type] = []
        self.activity_index[activity_type].append(len(self.records) - 1)
        
        logger.info(f"Activity logged: {activity_type} by {user_id} (ID: {record_id})")
        
        return record_id
    
    def get_history(
        self,
        activity_type: Optional[str] = None,
        user_id: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        risk_level: Optional[str] = None
    ) -> List[AuditRecord]:
        """Retrieve audit records with optional filtering.
        
        Args:
            activity_type: Filter by activity type
            user_id: Filter by user
            start_time: Filter by start time (ISO format)
            end_time: Filter by end time (ISO format)
            risk_level: Filter by risk level
            
        Returns:
            List of matching audit records
        """
        results = []
        
        for record in self.records:
            # Apply filters
            if activity_type and record.activity_type != activity_type:
                continue
            if user_id and record.user_id != user_id:
                continue
            if risk_level and record.risk_level != risk_level:
                continue
            
            # Time filtering
            if start_time and record.timestamp < start_time:
                continue
            if end_time and record.timestamp > end_time:
                continue
            
            results.append(record)
        
        logger.debug(f"Retrieved {len(results)} audit records")
        return results
    
    def verify_integrity(self) -> bool:
        """Verify integrity of audit trail.
        
        Checks that hash chain is unbroken.
        
        Returns:
            True if trail integrity verified, False otherwise
        """
        if not self.records:
            return True
        
        for i, record in enumerate(self.records):
            # Recalculate hash
            expected_hash = record.calculate_hash()
            
            if record.record_hash != expected_hash:
                logger.error(f"Hash mismatch at record {i}: {record.record_id}")
                return False
            
            # Verify chain
            if i > 0:
                expected_prev = self.records[i - 1].record_hash
                if record.previous_hash != expected_prev:
                    logger.error(f"Chain broken at record {i}: {record.record_id}")
                    return False
        
        logger.info("Audit trail integrity verified")
        return True
    
    def get_chain_of_custody(self, record_id: str) -> List[AuditRecord]:
        """Get chain of custody for a record.
        
        Retrieves the record and its predecessor chain.
        
        Args:
            record_id: Record ID to trace
            
        Returns:
            List of records in the chain leading to target record
        """
        target_idx = None
        for i, record in enumerate(self.records):
            if record.record_id == record_id:
                target_idx = i
                break
        
        if target_idx is None:
            logger.warning(f"Record not found: {record_id}")
            return []
        
        # Build chain by following previous_hash
        chain = [self.records[target_idx]]
        current_hash = self.records[target_idx].previous_hash
        
        for i in range(target_idx - 1, -1, -1):
            record = self.records[i]
            if record.record_hash == current_hash:
                chain.insert(0, record)
                current_hash = record.previous_hash
            
            if not current_hash:
                break
        
        logger.debug(f"Chain of custody for {record_id}: {len(chain)} records")
        return chain
    
    def get_statistics(self) -> Dict:
        """Get audit trail statistics.
        
        Returns:
            Dictionary with audit statistics
        """
        stats = {
            'total_records': len(self.records),
            'activities_by_type': {},
            'activities_by_user': {},
            'activities_by_risk': {},
            'success_count': 0,
            'failure_count': 0
        }
        
        for record in self.records:
            # Count by type
            if record.activity_type not in stats['activities_by_type']:
                stats['activities_by_type'][record.activity_type] = 0
            stats['activities_by_type'][record.activity_type] += 1
            
            # Count by user
            if record.user_id not in stats['activities_by_user']:
                stats['activities_by_user'][record.user_id] = 0
            stats['activities_by_user'][record.user_id] += 1
            
            # Count by risk
            if record.risk_level not in stats['activities_by_risk']:
                stats['activities_by_risk'][record.risk_level] = 0
            stats['activities_by_risk'][record.risk_level] += 1
            
            # Count success/failure
            if record.status == 'SUCCESS':
                stats['success_count'] += 1
            else:
                stats['failure_count'] += 1
        
        return stats
    
    def export_json(self) -> str:
        """Export audit trail as JSON.
        
        Returns:
            JSON string of all records
        """
        records_data = [r.to_dict() for r in self.records]
        return json.dumps(records_data, indent=2)
    
    def clear_records(self) -> None:
        """Clear all records (use with caution!).
        
        WARNING: This destroys audit history!
        """
        logger.warning("Clearing all audit records!")
        self.records.clear()
        self.activity_index.clear()
        self._record_counter = 0


def create_audit_trail() -> AuditTrail:
    """Factory function to create AuditTrail instance.
    
    Returns:
        AuditTrail instance
    """
    return AuditTrail()
