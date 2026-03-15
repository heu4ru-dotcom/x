import os
import json
import logging
from typing import Dict, Any
from core.observations import create_observation, ObservationType
from core.validator import verify_observation
from core.crypto_utils import sign_payload, verify_signature

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def test_hmac_lifecycle(tmp_path):
    """ Test that HMAC signing and verification works end-to-end. """
    
    # Setup mock pack dir
    pack_dir = str(tmp_path / "mock_pack")
    raw_dir = os.path.join(pack_dir, "raw_outputs")
    os.makedirs(raw_dir, exist_ok=True)
    
    # Create mock evidence file
    evidence_file = "test_tool.txt"
    evidence_path = os.path.join(raw_dir, evidence_file)
    content = "Line 1: Target is vulnerable to SQL injection.\nLine 2: Server: Apache/2.4.41\n"
    with open(evidence_path, "w") as f:
        f.write(content)
        
    # 1. Create a valid observation
    obs = create_observation(
        obs_type=ObservationType.PORT_OPEN,
        subject="test_tool",
        key="vuln_status",
        value="vulnerable",
        file_path=f"raw_outputs/{evidence_file}",
        line_start=1,
        line_end=1,
        quote="Target is vulnerable to SQL injection.",
        file_hash="mock_hash"
    )
    
    assert obs is not None
    assert "hmac_signature" in obs
    assert obs["schema_version"] == 3
    
    # 2. Verify Valid Observation
    ok, quote, reason = verify_observation(pack_dir, obs)
    assert ok is True
    assert "Target is vulnerable to SQL injection." in quote
    assert reason is None
    
    # 3. Tamper with Quote (Integrity Violation)
    tampered_obs = obs.copy()
    tampered_obs["signed_quote"] = "Target is NOT vulnerable."
    
    ok, quote, reason = verify_observation(pack_dir, tampered_obs)
    assert ok is False
    assert reason == "HMAC_INVALID"
    assert "_feedback" in tampered_obs
    assert tampered_obs["_feedback"]["reason"] == "HMAC_INVALID"
    assert "Signature mismatch" in tampered_obs["_feedback"]["actual_content"]

    # 4. Remove Signature
    no_sig_obs = obs.copy()
    del no_sig_obs["hmac_signature"]
    
    ok, quote, reason = verify_observation(pack_dir, no_sig_obs)
    assert ok is False
    assert reason == "HMAC_INVALID"
    assert no_sig_obs["_feedback"]["actual_content"] == "Missing HMAC signature"

    print("SUCCESS: test_hmac_lifecycle passed")

if __name__ == "__main__":
    # If run directly without pytest
    import sys
    from pathlib import Path
    tmp = Path("./tmp_test_hmac")
    if tmp.exists():
        import shutil
        shutil.rmtree(tmp)
    tmp.mkdir()
    try:
        test_hmac_lifecycle(tmp)
    finally:
        pass
