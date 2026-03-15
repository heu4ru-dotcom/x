"""
Normalized Observations Layer for CyberGuard-AI.
Provides a structured schema for tool output observations with strict evidence gating.
"""

import hashlib
import json
import logging
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from core.crypto_utils import sign_payload, KEY_ID, HMAC_ALG

class ObservationType(str, Enum):
    PORT_OPEN = "PORT_OPEN"
    HTTP_HEADER = "HTTP_HEADER"
    TLS_CERT = "TLS_CERT"
    ROBOTS_RULE = "ROBOTS_RULE"
    HTTP_STATUS = "HTTP_STATUS"
    SERVICE_BANNER = "SERVICE_BANNER"
    PATH_DISCOVERED = "PATH_DISCOVERED"
    PARAM_DISCOVERED = "PARAM_DISCOVERED"
    ROBOTS_DISALLOW = "ROBOTS_DISALLOW"
    ROBOTS_ALLOW = "ROBOTS_ALLOW"
    SITEMAP_URL = "SITEMAP_URL"
    SITEMAP_ENTRY = "SITEMAP_ENTRY"
    HTML_LINK = "HTML_LINK"
    JS_SCRIPT_SRC = "JS_SCRIPT_SRC"
    FORM_ACTION = "FORM_ACTION"
    INPUT_NAME = "INPUT_NAME"
    FORM_INPUT = "FORM_INPUT"
    # SQLmap / SQLi specific
    VULNERABLE_PARAMETER = "VULNERABLE_PARAMETER"
    SQL_INJECTION_PAYLOAD = "SQL_INJECTION_PAYLOAD"
    DBMS_FINGERPRINT = "DBMS_FINGERPRINT"
    SQL_INJECTION_NEGATIVE = "SQL_INJECTION_NEGATIVE"
    # SQLmap adapter v2: structured classification
    SQLMAP_RESULT_POSITIVE = "SQLMAP_RESULT_POSITIVE"
    SQLMAP_RESULT_NEGATIVE = "SQLMAP_RESULT_NEGATIVE"
    SQLMAP_INFO = "SQLMAP_INFO"
    SQLMAP_RUNTIME_WARNING = "SQLMAP_RUNTIME_WARNING"

def calculate_deterministic_id(obs_dict: Dict[str, Any]) -> str:
    """
    Calculate a deterministic hash ID based on core identity fields.
    """
    raw_ref = obs_dict.get("raw_ref", {})
    locator = raw_ref.get("locator", {})
    
    components = [
        str(obs_dict.get("observation_type", "")),
        str(obs_dict.get("subject", "")),
        str(obs_dict.get("key", "")),
        str(obs_dict.get("value", "")),
        str(raw_ref.get("file", "")),
        str(locator.get("line_start", "")),
        str(locator.get("line_end", ""))
    ]
    
    seed = "|".join(components).encode("utf-8")
    return hashlib.sha256(seed).hexdigest()

def validate_observation_dict(obs: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    """Strict schema validation."""
    required = ["observation_type", "subject", "key", "value", "raw_ref", "schema_version", "hmac_signature"]
    for k in required:
        if k not in obs:
            return False, f"Missing key: {k}"
            
    raw_ref = obs["raw_ref"]
    if "file" not in raw_ref or "locator" not in raw_ref:
        return False, "Malformed raw_ref: missing file or locator"
        
    locator = raw_ref["locator"]
    if not all(k in locator for k in ["line_start", "line_end"]):
        return False, "Malformed locator: missing line_start or line_end"
        
    try:
        ObservationType(obs["observation_type"])
    except ValueError:
        return False, f"Invalid type: {obs['observation_type']}"
        
    return True, None

def create_observation(
    obs_type: ObservationType,
    subject: str,
    key: str,
    value: Any,
    file_path: str,
    line_start: int,
    line_end: int,
    meta: Optional[Dict[str, Any]] = None,
    target_host: Optional[str] = None,
    quote: str = "",
    file_hash: str = ""
) -> Optional[Dict[str, Any]]:
    """Factory for validated observations with HMAC signing."""
    raw_ref = {
        "file": file_path,
        "locator": {
            "line_start": line_start,
            "line_end": line_end
        }
    }
    
    merged_meta = meta or {}
    if target_host:
        merged_meta["target"] = target_host
    
    obs = {
        "observation_type": obs_type.value,
        "subject": subject,
        "key": key,
        "value": value,
        "raw_ref": raw_ref,
        "meta": merged_meta,
        "schema_version": 3,
        "timestamp": datetime.now().isoformat(),
        "key_id": KEY_ID,
        "hmac_alg": HMAC_ALG
    }
    
    # Add deterministic ID
    obs["observation_id"] = calculate_deterministic_id(obs)
    
    # Payload for signing (Identity fields)
    signed_payload = {
        "obs_id": obs["observation_id"],
        "tool": subject, # subject often represents the tool/sub-tool
        "file": file_path,
        "line_start": line_start,
        "line_end": line_end,
        "quote": quote,
        "file_hash": file_hash,
        "schema": 3
    }
    
    obs["hmac_signature"] = sign_payload(signed_payload)
    
    # If quote/hash were provided, they should be in the obs for verification
    if quote: obs["signed_quote"] = quote
    if file_hash: obs["signed_file_hash"] = file_hash

    is_valid, err = validate_observation_dict(obs)
    if is_valid:
        return obs
    
    logger.error(f"[OBS_VAL_FAIL] {err} for {obs}")
    return None
