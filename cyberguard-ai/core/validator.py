"""
Core Validator for CyberGuard-AI.
Enforces an evidence-first gate with strict verbatim matching and a confidence rubric.
"""

import os
import logging
import re
from typing import Any, Dict, List, Optional, Tuple
from pathlib import Path
from core.observations import ObservationType

logger = logging.getLogger(__name__)

# ANSI escape code stripper — ensures verbatim quotes from disk are always clean
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")

def load_raw_content(pack_dir: str, rel_path: str) -> Optional[str]:
    """
    Read raw evidence file and normalize newlines to \n for consistent matching.
    Includes Task 6 Alias Resolution: checks manifest for canonical mappings.
    """
    full_path = Path(pack_dir) / rel_path
    
    # 1. Alias Resolution (Task 6)
    # Check for manifest to resolve aliases like sqlmap_0.txt -> rt3_sqlmap_0.txt
    resolved_path = rel_path
    manifest_dir = os.path.join(pack_dir, "raw_outputs")
    if not full_path.exists() and os.path.exists(manifest_dir):
        # Find latest manifest
        manifests = sorted([f for f in os.listdir(manifest_dir) if f.startswith("manifest_it")], reverse=True)
        if manifests:
            try:
                import json
                with open(os.path.join(manifest_dir, manifests[0]), "r") as f:
                    manifest = json.load(f)
                    aliases = manifest.get("canonical_aliases", [])
                    for entry in aliases:
                        if entry.get("alias") == rel_path:
                            resolved_path = f"raw_outputs/{entry.get('points_to')}"
                            full_path = Path(pack_dir) / resolved_path
                            logger.info(f"[VALIDATOR] Resolved alias {rel_path} -> {resolved_path}")
                            break
            except Exception as e:
                logger.debug(f"[VALIDATOR] Manifest read error during alias resolution: {e}")

    # 2. Standard Fallback: if rel_path is a bare filename, try under raw_outputs/
    if not full_path.exists() and not resolved_path.startswith("raw_outputs"):
        fallback = Path(pack_dir) / "raw_outputs" / resolved_path
        if fallback.exists():
            full_path = fallback
    
    if not full_path.exists():
        logger.error(f"[VALIDATOR] Missing raw evidence: {full_path} (original={rel_path})")
        return None
    
    try:
        # Read as BINARY to prevent Python's automatic \r\n -> \n translation.
        # On Windows, text mode silently converts \r\n to \n, which turns
        # Docker's \r\r\n into \r\n (leaving a stray \r). Reading as binary
        # preserves the raw bytes so our normalization chain works correctly.
        raw_bytes = full_path.read_bytes()
        content = raw_bytes.decode("utf-8", errors="replace")
        # Strip ANSI escape codes
        content = _ANSI_RE.sub("", content)
        # Normalize line endings: \r\r\n (Docker) -> \n, then \r\n -> \n, then stray \r -> \n
        content = content.replace("\r\r\n", "\n")
        content = content.replace("\r\n", "\n")
        content = content.replace("\r", "\n")
        return content
    except Exception as e:
        logger.error(f"[VALIDATOR] Failed to read {full_path}: {e}")
        return None

def extract_quote_by_raw_ref(raw_content: str, raw_ref: Dict[str, Any]) -> Optional[str]:
    """
    Extract exact lines from the normalized raw content.
    Strictly follows line-based policy. Rejects byte-based refs for Step 2.
    
    raw_ref schema (from create_observation):
        {"file": "...", "locator": {"line_start": N, "line_end": M}}
    """
    if "byte_start" in raw_ref or "byte_end" in raw_ref:
        logger.warning(f"[VALIDATOR] Byte offsets not supported in Step 2: {raw_ref}")
        return None
    
    # Lines are nested inside "locator" per create_observation() schema
    locator = raw_ref.get("locator", {})
    line_start = locator.get("line_start") if locator else raw_ref.get("line_start")
    line_end = locator.get("line_end") if locator else raw_ref.get("line_end")
    
    if line_start is None or line_end is None:
        logger.error(f"[VALIDATOR] Malformed raw_ref (missing lines): {raw_ref}")
        return None
    
    lines = raw_content.split("\n")
    # 1-indexed conversion
    try:
        # Slice lines. End is inclusive.
        extracted = lines[line_start-1 : line_end]
        return "\n".join(extracted)
    except IndexError:
        logger.error(f"[VALIDATOR] Line range out of bounds: {line_start}-{line_end}")
        return None

def is_verbatim_substring(quote: str, raw_content: str) -> bool:
    """
    Exact substring check. Relies on previous normalization of both to \n.
    """
    if not quote:
        return False
    return quote in raw_content

def classify_confidence(obs_type_str: str, quote: str, value: Any) -> str:
    """
    Assign confidence based on the rubric.
    - CONFIRMED: High-confidence tools/matches.
    - LIKELY: Partial or weak evidence.
    """
    try:
        obs_type = ObservationType(obs_type_str)
    except ValueError:
        return "UNCONFIRMED"

    # 1. Ports and Status are generally high confidence if matched
    if obs_type in [ObservationType.PORT_OPEN, ObservationType.HTTP_STATUS]:
        return "CONFIRMED"
    
    # 2. HTTP Headers: LIKELY if value is generic/missing version
    if obs_type == ObservationType.HTTP_HEADER:
        # Example: Server: Apache (no version) -> LIKELY
        # If we have digits in the value, it likely contains a version string
        if any(char.isdigit() for char in str(value)):
            return "CONFIRMED"
        return "LIKELY"
    
    # 3. Banner/Robots: Generally confirmed if verbatim match exists
    if obs_type in [ObservationType.SERVICE_BANNER, ObservationType.ROBOTS_RULE]:
        return "CONFIRMED"
    
    # RT3 / Vulnerability Parameters: Baseline LIKELY for grounding
    if obs_type == ObservationType.VULNERABLE_PARAMETER:
        return "LIKELY"
    
    return "LIKELY"

def verify_observation(pack_dir: str, observation: Dict[str, Any]) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Validate a single observation against disk.
    Returns (ok, quote, reason)
    
    Enhanced with Explainable Rejection Feedback:
    When a rejection occurs, a RejectionFeedback object is attached to
    the observation dict under '_feedback' key for agent consumption.
    """
    from core.rejection_feedback import create_feedback, RejectionReason
    from core.crypto_utils import verify_signature

    # 1. Signature Verification (Task 8)
    schema_version = observation.get("schema_version", 0)
    signature = observation.get("hmac_signature")
    
    if schema_version >= 3:
        if not signature:
            fb = create_feedback(observation, RejectionReason.HMAC_INVALID, severity="CRITICAL", actual="Missing HMAC signature")
            observation["_feedback"] = fb.to_dict()
            return False, None, "HMAC_INVALID"
        
        # Reconstruct signed payload
        raw_ref = observation.get("raw_ref", {})
        locator = raw_ref.get("locator", {})
        signed_payload = {
            "obs_id": observation.get("observation_id"),
            "tool": observation.get("subject"),
            "file": raw_ref.get("file"),
            "line_start": locator.get("line_start"),
            "line_end": locator.get("line_end"),
            "quote": observation.get("signed_quote", ""),
            "file_hash": observation.get("signed_file_hash", ""),
            "schema": observation.get("schema_version")
        }
        
        if not verify_signature(signed_payload, signature):
            fb = create_feedback(observation, RejectionReason.HMAC_INVALID, severity="CRITICAL", actual="Signature mismatch")
            observation["_feedback"] = fb.to_dict()
            return False, None, "HMAC_INVALID"
        
        logger.debug(f"[VALIDATOR] HMAC verified for {observation.get('observation_id')}")

    raw_ref = observation.get("raw_ref")
    if not raw_ref:
        fb = create_feedback(observation, RejectionReason.MISSING_RAW_REF, severity="CRITICAL")
        observation["_feedback"] = fb.to_dict()
        return False, None, "MISSING_RAW_REF"
    
    # Key is "file" per create_observation() schema (not "file_path")
    rel_path = raw_ref.get("file") or raw_ref.get("file_path")
    if not rel_path:
        fb = create_feedback(observation, RejectionReason.MISSING_FILE_PATH, severity="CRITICAL")
        observation["_feedback"] = fb.to_dict()
        return False, None, "MISSING_FILE_PATH"
    
    raw_content = load_raw_content(pack_dir, rel_path)
    if not raw_content:
        fb = create_feedback(
            observation, RejectionReason.FILE_NOT_FOUND,
            expected=f"Evidence file at: {rel_path}",
            actual="File does not exist",
            severity="CRITICAL",
        )
        observation["_feedback"] = fb.to_dict()
        return False, None, f"FILE_NOT_FOUND: {rel_path}"
    
    quote = extract_quote_by_raw_ref(raw_content, raw_ref)
    if quote is None:
        locator = raw_ref.get("locator", {})
        fb = create_feedback(
            observation, RejectionReason.EXTRACTION_FAILED,
            expected=f"Lines {locator.get('line_start')}-{locator.get('line_end')} in {rel_path}",
            actual="Could not extract the referenced lines",
        )
        observation["_feedback"] = fb.to_dict()
        return False, None, "EXTRACTION_FAILED"
    
    # Task 8: Strict Verbatim check for signed_quote (v3+)
    if schema_version >= 3:
        signed_quote = observation.get("signed_quote", "")
        if signed_quote and not (is_verbatim_substring(signed_quote, quote) or is_verbatim_substring(quote, signed_quote)):
            fb = create_feedback(
                observation, RejectionReason.VERBATIM_MISMATCH,
                expected=signed_quote,
                actual=quote,
                severity="CRITICAL"
            )
            observation["_feedback"] = fb.to_dict()
            logger.error(f"[VALIDATOR] VERBATIM_MISMATCH: {rel_path} signed_quote does not match disk.")
            return False, quote, "VERBATIM_MISMATCH"

    # Substring check for legacy
    if not is_verbatim_substring(quote, raw_content):
        locator = raw_ref.get("locator", {})
        line_start = locator.get("line_start", "?")
        logger.error(f"VALIDATOR_REJECT: Verbatim mismatch {rel_path}:{line_start}")
        fb = create_feedback(
            observation, RejectionReason.VERBATIM_MISMATCH,
            expected=quote[:300],
            actual="Content does not match evidence on disk",
        )
        observation["_feedback"] = fb.to_dict()
        from core.trace import trace_reject
        trace_reject(pack_dir, "validator", "validate_observation", iteration=0, 
                     reason="QUOTE_MISMATCH", refs={"raw_files": [rel_path]})
        return False, None, "VERBATIM_MISMATCH"
        
    return True, quote, None
