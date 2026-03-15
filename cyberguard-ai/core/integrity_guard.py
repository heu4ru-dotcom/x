"""
Evidence Integrity Guard for CyberGuard-AI.

Provides tamper detection for observations by computing and verifying
SHA-256 hashes of evidence content at creation time. Any observation
whose evidence has been modified after creation will be rejected.

Design:
    - At observation creation: compute content_hash from raw evidence
    - At validation time: recompute and compare
    - Mismatch = immediate TAMPER_DETECTED rejection (fail-closed)
"""

import hashlib
import hmac
import json
import logging
import os
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# HMAC key derived from environment or a default (production should use env)
_HMAC_KEY = os.environ.get("CG_INTEGRITY_KEY", "cyberguard-evidence-integrity-v1").encode("utf-8")


# ---------------------------------------------------------------------------
# Data Structures
# ---------------------------------------------------------------------------

@dataclass
class IntegrityRecord:
    """A signed hash record for one observation."""
    observation_id: str
    content_hash: str      # SHA-256 of the raw evidence content
    hmac_signature: str    # HMAC-SHA256 of the content_hash using system key
    file_path: str
    line_start: int
    line_end: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class IntegrityVerdict:
    """Result of integrity verification."""
    observation_id: str
    verified: bool
    reason: str        # "VERIFIED", "TAMPER_DETECTED", "FILE_MISSING", "HASH_MISMATCH"
    expected_hash: str
    actual_hash: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Core Functions
# ---------------------------------------------------------------------------

def compute_content_hash(content: str) -> str:
    """Compute SHA-256 hash of evidence content."""
    normalized = content.replace("\r\n", "\n")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def compute_hmac_signature(content_hash: str) -> str:
    """Sign a content hash using HMAC-SHA256 with the system key."""
    return hmac.new(_HMAC_KEY, content_hash.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_hmac_signature(content_hash: str, signature: str) -> bool:
    """Verify an HMAC signature (constant-time comparison)."""
    expected = compute_hmac_signature(content_hash)
    return hmac.compare_digest(expected, signature)


def sign_observation(observation: Dict[str, Any], pack_dir: str) -> Optional[IntegrityRecord]:
    """
    Create an integrity record for an observation by reading and hashing
    the referenced raw evidence file.
    
    Args:
        observation: The observation dict (from create_observation).
        pack_dir: Path to the evidence pack directory.
    
    Returns:
        IntegrityRecord if successful, None if evidence file is missing.
    """
    obs_id = observation.get("observation_id", "")
    raw_ref = observation.get("raw_ref", {})
    file_path = raw_ref.get("file", "")
    locator = raw_ref.get("locator", {})
    line_start = locator.get("line_start", 0)
    line_end = locator.get("line_end", 0)

    if not file_path:
        logger.warning(f"[INTEGRITY] No file_path in observation {obs_id}")
        return None

    # Read the raw evidence
    full_path = Path(pack_dir) / file_path
    if not full_path.exists():
        # Try fallback under raw_outputs/
        fallback = Path(pack_dir) / "raw_outputs" / file_path
        if fallback.exists():
            full_path = fallback
        else:
            logger.warning(f"[INTEGRITY] Evidence file missing: {file_path}")
            return None

    try:
        content = full_path.read_text(encoding="utf-8", errors="replace")
        content = content.replace("\r\n", "\n")
    except Exception as e:
        logger.error(f"[INTEGRITY] Failed to read {full_path}: {e}")
        return None

    # Extract the specific lines referenced by the observation
    lines = content.split("\n")
    try:
        referenced_content = "\n".join(lines[line_start - 1: line_end])
    except IndexError:
        referenced_content = content  # fallback: hash entire file

    content_hash = compute_content_hash(referenced_content)
    signature = compute_hmac_signature(content_hash)

    record = IntegrityRecord(
        observation_id=obs_id,
        content_hash=content_hash,
        hmac_signature=signature,
        file_path=file_path,
        line_start=line_start,
        line_end=line_end,
    )

    logger.debug(f"[INTEGRITY] Signed: {obs_id} hash={content_hash[:16]}...")
    return record


def verify_observation_integrity(
    observation: Dict[str, Any],
    record: IntegrityRecord,
    pack_dir: str,
) -> IntegrityVerdict:
    """
    Verify that an observation's evidence has not been tampered with.
    
    Steps:
        1. Verify HMAC signature on the stored hash (detect record tampering).
        2. Re-read the evidence file and recompute the hash.
        3. Compare current hash with the stored hash.
    
    Args:
        observation: The observation dict.
        record: The IntegrityRecord created at sign time.
        pack_dir: Path to evidence pack.
    
    Returns:
        IntegrityVerdict with verification result.
    """
    obs_id = observation.get("observation_id", record.observation_id)

    # 1. Verify HMAC (detect record tampering)
    if not verify_hmac_signature(record.content_hash, record.hmac_signature):
        logger.error(f"[INTEGRITY] HMAC INVALID for {obs_id} — record may be tampered!")
        return IntegrityVerdict(
            observation_id=obs_id,
            verified=False,
            reason="HMAC_INVALID",
            expected_hash=record.content_hash,
            actual_hash="N/A",
        )

    # 2. Re-read and hash the evidence
    full_path = Path(pack_dir) / record.file_path
    if not full_path.exists():
        fallback = Path(pack_dir) / "raw_outputs" / record.file_path
        if fallback.exists():
            full_path = fallback
        else:
            return IntegrityVerdict(
                observation_id=obs_id,
                verified=False,
                reason="FILE_MISSING",
                expected_hash=record.content_hash,
                actual_hash="MISSING",
            )

    try:
        content = full_path.read_text(encoding="utf-8", errors="replace")
        content = content.replace("\r\n", "\n")
    except Exception as e:
        return IntegrityVerdict(
            observation_id=obs_id,
            verified=False,
            reason=f"READ_ERROR: {e}",
            expected_hash=record.content_hash,
            actual_hash="ERROR",
        )

    lines = content.split("\n")
    try:
        referenced_content = "\n".join(lines[record.line_start - 1: record.line_end])
    except IndexError:
        referenced_content = content

    current_hash = compute_content_hash(referenced_content)

    # 3. Compare
    if current_hash != record.content_hash:
        logger.error(
            f"[INTEGRITY] TAMPER_DETECTED: {obs_id} "
            f"expected={record.content_hash[:16]}... got={current_hash[:16]}..."
        )
        return IntegrityVerdict(
            observation_id=obs_id,
            verified=False,
            reason="TAMPER_DETECTED",
            expected_hash=record.content_hash,
            actual_hash=current_hash,
        )

    return IntegrityVerdict(
        observation_id=obs_id,
        verified=True,
        reason="VERIFIED",
        expected_hash=record.content_hash,
        actual_hash=current_hash,
    )


# ---------------------------------------------------------------------------
# Batch Operations
# ---------------------------------------------------------------------------

def sign_all_observations(
    observations: List[Dict[str, Any]],
    pack_dir: str,
) -> Dict[str, IntegrityRecord]:
    """Sign all observations and return a mapping of obs_id -> record."""
    records = {}
    for obs in observations:
        record = sign_observation(obs, pack_dir)
        if record:
            records[record.observation_id] = record
    logger.info(f"[INTEGRITY] Signed {len(records)}/{len(observations)} observations")
    return records


def verify_all_observations(
    observations: List[Dict[str, Any]],
    records: Dict[str, IntegrityRecord],
    pack_dir: str,
) -> Tuple[bool, List[IntegrityVerdict]]:
    """
    Verify all observations against their integrity records.
    Returns (all_passed, list_of_verdicts).
    Fail-closed: ANY tampered observation = entire batch fails.
    """
    verdicts = []
    all_passed = True

    for obs in observations:
        obs_id = obs.get("observation_id", "")
        record = records.get(obs_id)
        if not record:
            verdict = IntegrityVerdict(
                observation_id=obs_id,
                verified=False,
                reason="NO_INTEGRITY_RECORD",
                expected_hash="N/A",
                actual_hash="N/A",
            )
            verdicts.append(verdict)
            all_passed = False
            continue

        verdict = verify_observation_integrity(obs, record, pack_dir)
        verdicts.append(verdict)
        if not verdict.verified:
            all_passed = False

    passed = sum(1 for v in verdicts if v.verified)
    failed = len(verdicts) - passed
    logger.info(f"[INTEGRITY] Verification: {passed} passed, {failed} failed (all_ok={all_passed})")
    return all_passed, verdicts


def save_integrity_manifest(records: Dict[str, IntegrityRecord], path: str) -> None:
    """Save all integrity records to a JSON manifest file."""
    data = {
        "version": "v1",
        "records": {k: v.to_dict() for k, v in records.items()}
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    logger.info(f"[INTEGRITY] Manifest saved: {path} ({len(records)} records)")


def load_integrity_manifest(path: str) -> Dict[str, IntegrityRecord]:
    """Load integrity records from a JSON manifest file."""
    if not os.path.exists(path):
        logger.warning(f"[INTEGRITY] Manifest not found: {path}")
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        records = {}
        for obs_id, rec_dict in data.get("records", {}).items():
            records[obs_id] = IntegrityRecord(**rec_dict)
        logger.info(f"[INTEGRITY] Loaded {len(records)} records from manifest")
        return records
    except Exception as e:
        logger.error(f"[INTEGRITY] Failed to load manifest: {e}")
        return {}
