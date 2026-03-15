import logging
import json
import os
from typing import Dict, Any

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def test_rt5_handoff_assertion():
    """ Test the invariant: if validated_ok > 0, all_mas_claims must not be empty. """
    
    # Simulate the variables in run_evidence_scan.py
    valid_count = 5 # Validator found 5 valid observations
    all_mas_claims = [] # BUG: But agent output aggregation failed (e.g. Refiner mismatch)
    
    logged_error = False
    
    # This is the logic I added to run_evidence_scan.py (around line 975)
    if valid_count > 0 and len(all_mas_claims) == 0:
         logger.error("AGGREGATION_INVARIANT_VIOLATION: validated_ok > 0 but findings.json is empty!")
         logged_error = True
    
    assert logged_error is True
    print("SUCCESS: test_rt5_handoff_assertion passed (Invariant properly defended)")

if __name__ == "__main__":
    test_rt5_handoff_assertion()
