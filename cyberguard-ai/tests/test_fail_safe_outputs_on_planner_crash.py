import os
import sys
import unittest
import shutil
import json
import subprocess
import glob

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

class TestFailSafePersistence(unittest.TestCase):
    def setUp(self):
        self.mock_pack_base = "evidence_packs_test"
        if os.path.exists(self.mock_pack_base):
            shutil.rmtree(self.mock_pack_base)
        os.makedirs(self.mock_pack_base)

    def tearDown(self):
        if os.path.exists(self.mock_pack_base):
            shutil.rmtree(self.mock_pack_base)

    def test_pipeline_crash_persistence(self):
        """Verify that a crash in collaboration still writes artifacts."""
        test_script = "tests/mock_crash_scan.py"
        escaped_pack_base = self.mock_pack_base.replace('\\', '\\\\')
        with open(test_script, "w", encoding="utf-8") as f:
            f.write(f"""
import sys
import os
import json
import logging
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from scripts.run_evidence_scan import run_deep_scan_with_evidence
from core.evidence_collector import EvidenceCollector
from unittest.mock import patch

# Mock EvidenceCollector to use our test base dir
orig_init = EvidenceCollector.__init__
def mock_init(self, base_dir="{escaped_pack_base}"):
    orig_init(self, base_dir=base_dir)
    print(f"MOCK_PACK_PATH: {{self.pack_path}}")

with patch('core.evidence_collector.EvidenceCollector.__init__', mock_init):
    with patch('core.latent_mas.LatentMAS.sequential_collaboration') as mock_collab:
        mock_collab.side_effect = Exception("PLANNER_EXPLOSION")
        try:
            run_deep_scan_with_evidence("127.0.0.1")
        except SystemExit:
            pass
        except Exception as e:
            print(f"Caught top-level: {{e}}")
""")
        
        # Run the mock crash scan
        res = subprocess.run([sys.executable, test_script], capture_output=True, text=True)
        print("--- SUBPROCESS STDOUT ---")
        print(res.stdout)
        print("--- SUBPROCESS STDERR ---")
        print(res.stderr)
        
        # Extract pack path from stdout
        import re
        match = re.search(r"MOCK_PACK_PATH: (.*)", res.stdout)
        if not match:
            self.fail(f"Could not find MOCK_PACK_PATH in subprocess output. Out: {res.stdout}, Err: {res.stderr}")
            
        pack_path = match.group(1).strip()
        
        # ASSERTIONS
        # 1. error.json exists
        error_file = os.path.join(pack_path, "logs", "error.json")
        self.assertTrue(os.path.exists(error_file), f"logs/error.json missing at {error_file}")
        with open(error_file, 'r', encoding='utf-8') as f:
            err = json.load(f)
            self.assertEqual(err["error_message"], "PLANNER_EXPLOSION")
            
        # 2. findings.json exists (empty)
        findings_file = os.path.join(pack_path, "findings.json")
        self.assertTrue(os.path.exists(findings_file), "findings.json missing")
        with open(findings_file, 'r', encoding='utf-8') as f:
            data = json.load(f)
            self.assertEqual(data["claims"], [])
            
        # 3. planning/ artifacts exist
        plan_file = os.path.join(pack_path, "planning", "planning_plan_it0.json")
        self.assertTrue(os.path.exists(plan_file), "planning_plan_it0.json missing")
        
        # 4. report_final.md contains fail-closed message
        report_file = os.path.join(pack_path, "report_final.md")
        with open(report_file, 'r', encoding='utf-8') as f:
            content = f.read()
            self.assertIn("# Scan Failed (Fail-Closed)", content)
            
        # 5. Validator runs and handles it
        val_out = os.path.join(pack_path, "validator_output.json")
        val_cmd = [sys.executable, "scripts/validator.py", "--evidence", pack_path, "--out", val_out]
        val_res = subprocess.run(val_cmd, capture_output=True, text=True)
        
        self.assertIn("FAIL", val_res.stdout)
        self.assertTrue(os.path.exists(val_out))
        with open(val_out, 'r', encoding='utf-8') as f:
            val_data = json.load(f)
            self.assertFalse(val_data["validation_summary"]["all_pass"])

        # Cleanup
        os.remove(test_script)

if __name__ == "__main__":
    unittest.main()
