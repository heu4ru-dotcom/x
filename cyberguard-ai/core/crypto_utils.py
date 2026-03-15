import os
import json
import hmac
import hashlib
import logging
from typing import Any, Dict, Optional
from pathlib import Path

logger = logging.getLogger(__name__)

# Key Metadata
KEY_ID = "cyberguard_v1"
HMAC_ALG = "HS256"

def get_base_dir() -> Path:
    return Path(__file__).resolve().parent.parent

def canonicalize_json(data: Dict[str, Any]) -> str:
    """
    Produce a deterministic JSON string:
    - Sorted keys
    - No random whitespace (separators=(',', ':'))
    - UTF-8 encoding
    """
    return json.dumps(data, sort_keys=True, separators=(',', ':'))

def _get_key_path() -> Path:
    return get_base_dir() / "config" / "hmac.key.enc"

def _derive_seed() -> bytes:
    """Derive a salt/seed from Secure Boot environment."""
    sig_path = get_base_dir() / "config" / "execution_signature.json"
    env_entropy = os.environ.get("COMPUTERNAME", "") + os.environ.get("USERNAME", "") 
    
    if sig_path.exists():
        with open(sig_path, "rb") as f:
            file_entropy = f.read()
    else:
        file_entropy = b"UNSECURE_BOOT_FALLBACK"
        
    seed_material = file_entropy + env_entropy.encode("utf-8")
    return hashlib.sha256(seed_material).digest()

def get_hmac_key() -> bytes:
    """ Retrieve or generate the HMAC key, protected by DPAPI on Windows. """
    key_path = _get_key_path()
    
    # Try loading existing key
    if key_path.exists():
        try:
            with open(key_path, "rb") as f:
                encrypted_key = f.read()
            
            if os.name == 'nt':
                import win32crypt
                # DPAPI Decrypt
                decrypted = win32crypt.CryptUnprotectData(encrypted_key, None, None, None, 0)
                return decrypted[1]
            else:
                # Fallback for non-windows (keyring or plain for now as per user preference)
                return encrypted_key 
        except Exception as e:
            logger.error(f"Failed to load HMAC key: {e}")

    # Generate new key
    logger.info("Generating new HMAC key...")
    new_key = _derive_seed() # Use derived seed as the root key material
    
    try:
        os.makedirs(key_path.parent, exist_ok=True)
        if os.name == 'nt':
            import win32crypt
            # DPAPI Encrypt
            encrypted = win32crypt.CryptProtectData(new_key, "CyberGuard HMAC Key", None, None, None, 0)
            with open(key_path, "wb") as f:
                f.write(encrypted)
        else:
            with open(key_path, "wb") as f:
                f.write(new_key)
    except Exception as e:
        logger.error(f"Failed to save HMAC key: {e}")
        
    return new_key

def sign_payload(payload: Dict[str, Any]) -> str:
    """Sign a canonicalized payload using HMAC-SHA256."""
    key = get_hmac_key()
    canonical = canonicalize_json(payload)
    signature = hmac.new(key, canonical.encode('utf-8'), hashlib.sha256).hexdigest()
    return signature

def verify_signature(payload: Dict[str, Any], signature: str) -> bool:
    """Verify an HMAC-SHA256 signature against a payload."""
    expected = sign_payload(payload)
    return hmac.compare_digest(expected, signature)
