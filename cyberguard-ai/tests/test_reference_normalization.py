import os
import json
import logging
from typing import Dict, Any
from agents.scanner import ScannerAgent
from core.observations import ObservationType

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def test_path_normalization():
    """ Test that ScannerAgent uses the provided file_path correctly. """
    
    # Mock model loader
    class MockModelLoader:
        def __init__(self):
            self.config = type('obj', (object,), {'model': type('obj', (object,), {'max_tokens': 100})})
    
    scanner = ScannerAgent(model_loader=MockModelLoader())
    
    # 1. Test extract_observations with explicit path
    stdout = "80/tcp open http\n"
    # Case: RT3 sqlmap output (Task 10)
    task_id = "sqlmap_0"
    explicit_file = "rt3_sqlmap_0.txt"
    
    # We expect observations to have file_path = rt3_sqlmap_0.txt
    obs_list = scanner.extract_observations(
        tool="nmap", # Using nmap adapter for simple testing
        stdout=stdout,
        iteration=3,
        task_id=task_id,
        file_path=explicit_file
    )
    
    assert len(obs_list) > 0
    obs = obs_list[0]
    assert obs["raw_ref"]["file"] == explicit_file
    assert "rt3_" in obs["raw_ref"]["file"]
    
    # 2. Test fallback (Task 10 ensureing no regressions)
    obs_list_fallback = scanner.extract_observations(
        tool="nmap",
        stdout=stdout,
        iteration=1,
        task_id="nmap_scan"
    )
    assert obs_list_fallback[0]["raw_ref"]["file"] == "raw_outputs/nmap_scan.txt"

    print("SUCCESS: test_path_normalization passed")

if __name__ == "__main__":
    test_path_normalization()
