"""
Execution Signature Protection Module

Provides HMAC-based file integrity verification for critical system files.
Ensures v2 files haven't been tampered with.

Classes:
    ExecutionSignature: HMAC signing and verification
"""

import hmac
import hashlib
import json
import os
from typing import Dict, Optional, Tuple
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass, asdict
import logging

logger = logging.getLogger(__name__)


@dataclass
class SignatureMetadata:
    """Metadata for a file signature."""
    file_path: str
    file_hash: str
    signature: str
    created_at: str
    key_version: int
    
    def to_dict(self) -> Dict:
        """Convert to dictionary."""
        return asdict(self)


class ExecutionSignature:
    """HMAC-based file integrity protection system.
    
    Provides cryptographic signing and verification of files to ensure
    they haven't been modified. Uses HMAC-SHA256 for security.
    
    Attributes:
        key_path: Path to HMAC key file
        key: Current HMAC key
        key_version: Version number of current key
        signature_cache: Cache of recent signatures
    """
    
    def __init__(self, key_path: str = "config/hmac.key", auto_create: bool = True):
        """Initialize ExecutionSignature.
        
        Args:
            key_path: Path to store/load HMAC key
            auto_create: Auto-create key if not exists
        """
        self.key_path = Path(key_path)
        self.key_version = 1
        self.signature_cache: Dict[str, SignatureMetadata] = {}
        
        # Ensure parent directory exists
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Load or create key
        if self.key_path.exists():
            self.key = self._load_key()
        elif auto_create:
            self.key = self._generate_key()
            self._save_key()
        else:
            raise FileNotFoundError(f"HMAC key not found at {self.key_path}")
    
    def _generate_key(self, length: int = 32) -> bytes:
        """Generate a new random HMAC key.
        
        Args:
            length: Key length in bytes (default 32 for SHA256)
            
        Returns:
            Random bytes for HMAC key
        """
        return os.urandom(length)
    
    def _save_key(self) -> None:
        """Save HMAC key to file."""
        try:
            with open(self.key_path, 'wb') as f:
                f.write(self.key)
            logger.info(f"HMAC key saved to {self.key_path}")
        except Exception as e:
            logger.error(f"Failed to save HMAC key: {e}")
            raise
    
    def _load_key(self) -> bytes:
        """Load HMAC key from file.
        
        Returns:
            HMAC key bytes
        """
        try:
            with open(self.key_path, 'rb') as f:
                key = f.read()
            logger.debug(f"HMAC key loaded from {self.key_path}")
            return key
        except Exception as e:
            logger.error(f"Failed to load HMAC key: {e}")
            raise
    
    def sign_data(self, data: bytes) -> str:
        """Create HMAC signature for data.
        
        Args:
            data: Data bytes to sign
            
        Returns:
            Hex-encoded HMAC signature
        """
        signature = hmac.new(self.key, data, hashlib.sha256).hexdigest()
        logger.debug(f"Signature created: {signature[:16]}...")
        return signature
    
    def sign_file(self, file_path: str) -> Tuple[str, SignatureMetadata]:
        """Create HMAC signature for file.
        
        Args:
            file_path: Path to file to sign
            
        Returns:
            Tuple of (signature, metadata)
            
        Raises:
            FileNotFoundError: If file doesn't exist
        """
        file_path = Path(file_path)
        
        if not file_path.exists():
            logger.error(f"File not found: {file_path}")
            raise FileNotFoundError(f"File not found: {file_path}")
        
        # Read file
        with open(file_path, 'rb') as f:
            file_data = f.read()
        
        # Create signature
        signature = self.sign_data(file_data)
        
        # Create metadata
        file_hash = hashlib.sha256(file_data).hexdigest()
        metadata = SignatureMetadata(
            file_path=str(file_path),
            file_hash=file_hash,
            signature=signature,
            created_at=datetime.now().isoformat(),
            key_version=self.key_version
        )
        
        # Cache
        self.signature_cache[str(file_path)] = metadata
        
        logger.info(f"File signed: {file_path}")
        return signature, metadata
    
    def verify_file(self, file_path: str, signature: str) -> bool:
        """Verify file integrity with signature.
        
        Args:
            file_path: Path to file to verify
            signature: Expected HMAC signature (hex-encoded)
            
        Returns:
            True if signature matches, False otherwise
            
        Raises:
            FileNotFoundError: If file doesn't exist
        """
        file_path = Path(file_path)
        
        if not file_path.exists():
            logger.error(f"File not found: {file_path}")
            raise FileNotFoundError(f"File not found: {file_path}")
        
        # Read file
        with open(file_path, 'rb') as f:
            file_data = f.read()
        
        # Calculate signature
        calculated_signature = self.sign_data(file_data)
        
        # Compare (using constant-time comparison)
        is_valid = hmac.compare_digest(calculated_signature, signature)
        
        if is_valid:
            logger.info(f"Signature verified: {file_path}")
        else:
            logger.warning(f"Signature mismatch: {file_path}")
        
        return is_valid
    
    def verify_data(self, data: bytes, signature: str) -> bool:
        """Verify data integrity with signature.
        
        Args:
            data: Data bytes to verify
            signature: Expected HMAC signature (hex-encoded)
            
        Returns:
            True if signature matches, False otherwise
        """
        calculated_signature = self.sign_data(data)
        is_valid = hmac.compare_digest(calculated_signature, signature)
        
        if is_valid:
            logger.debug("Data signature verified")
        else:
            logger.warning("Data signature mismatch")
        
        return is_valid
    
    def sign_batch(self, file_paths: list) -> Dict[str, Tuple[str, SignatureMetadata]]:
        """Sign multiple files at once.
        
        Args:
            file_paths: List of file paths to sign
            
        Returns:
            Dictionary mapping file paths to (signature, metadata) tuples
        """
        results = {}
        for file_path in file_paths:
            try:
                signature, metadata = self.sign_file(file_path)
                results[file_path] = (signature, metadata)
            except Exception as e:
                logger.error(f"Failed to sign {file_path}: {e}")
                results[file_path] = (None, None)
        
        return results
    
    def verify_batch(self, files_with_signatures: Dict[str, str]) -> Dict[str, bool]:
        """Verify multiple files at once.
        
        Args:
            files_with_signatures: Dict mapping file paths to expected signatures
            
        Returns:
            Dictionary mapping file paths to verification results
        """
        results = {}
        for file_path, signature in files_with_signatures.items():
            try:
                is_valid = self.verify_file(file_path, signature)
                results[file_path] = is_valid
            except Exception as e:
                logger.error(f"Failed to verify {file_path}: {e}")
                results[file_path] = False
        
        return results
    
    def rotate_key(self) -> str:
        """Rotate to a new HMAC key.
        
        Saves old key version and creates new one.
        
        Returns:
            Path to backup of old key
        """
        # Backup old key
        backup_path = self.key_path.with_suffix(f'.v{self.key_version}.bak')
        if self.key_path.exists():
            with open(self.key_path, 'rb') as f:
                old_key = f.read()
            with open(backup_path, 'wb') as f:
                f.write(old_key)
        
        # Generate new key
        self.key = self._generate_key()
        self.key_version += 1
        self._save_key()
        
        logger.info(f"Key rotated. Old key backed up to: {backup_path}")
        return str(backup_path)
    
    def get_cache_stats(self) -> Dict:
        """Get signature cache statistics.
        
        Returns:
            Cache statistics dictionary
        """
        return {
            'cache_size': len(self.signature_cache),
            'key_version': self.key_version,
            'cached_files': list(self.signature_cache.keys())
        }
    
    def clear_cache(self) -> None:
        """Clear signature cache."""
        self.signature_cache.clear()
        logger.debug("Signature cache cleared")


def create_execution_signature(key_path: str = "config/hmac.key") -> ExecutionSignature:
    """Factory function to create ExecutionSignature instance.
    
    Args:
        key_path: Path to HMAC key
        
    Returns:
        ExecutionSignature instance
    """
    return ExecutionSignature(key_path=key_path, auto_create=True)
