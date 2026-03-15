import os
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

class TestRT5MetadataAware(unittest.TestCase):
    def setUp(self):
        self.test_dir = Path("g:/shanon ai agent/cyberguard-ai/tmp/test_rt5_metadata")
        if self.test_dir.exists():
            shutil.rmtree(self.test_dir)
        self.test_dir.mkdir(parents=True)
        
        self.raw_outputs = self.test_dir / "raw_outputs"
        self.raw_outputs.mkdir()
        
        # Create a dummy evidence file
        with open(self.raw_outputs / "evidence.txt", "w") as f:
            f.write("Line 1: SQL Injection confirmed.\n")
            f.write("Line 2: Target is vulnerable.\n")
            f.write("Line 3: Apache/2.4.41\n")

    def run_validator(self, findings):
        findings_path = self.test_dir / "findings.json"
        with open(findings_path, "w") as f:
            json.dump({"claims": findings}, f)
            
        # Create a dummy report that mentions the findings
        report_path = self.test_dir / "report_final.md"
        report_text = "# Security Report\n\n"
        for f in findings:
            report_text += f"## {f.get('title')}\n{f.get('rationale', '')}\n"
        
        with open(report_path, "w") as f:
            f.write(report_text)
            
        validator_script = "g:/shanon ai agent/cyberguard-ai/scripts/validator.py"
        out_path = self.test_dir / "validator_output.json"
        
        cmd = [
            sys.executable,
            validator_script,
            "--evidence", str(self.test_dir),
            "--out", str(out_path)
        ]
        result = subprocess.run(cmd, capture_output=True, text=True)
        
        if out_path.exists():
            with open(out_path, "r") as f:
                return json.load(f), result
        return None, result

    def test_valid_metadata(self):
        findings = [{
            "id": "FND-1",
            "title": "SQL Injection",
            "severity": "High",
            "confidence_label": "CONFIRMED",
            "rationale": "SQL Injection confirmed.",
            "evidence_snippet": "SQL Injection confirmed.",
            "raw_refs": [{"file": "evidence.txt", "locator": {"line_start": 1, "line_end": 1}}],
            "reproduction_steps": "Step 1: Test."
        }]
        output, res = self.run_validator(findings)
        self.assertTrue(output["validation_summary"]["all_pass"], f"Should pass. Output: {res.stdout}\n{res.stderr}")
        self.assertEqual(output["validation_summary"]["metadata_violations_count"], 0)

    def test_malformed_metadata(self):
        # Invalid line range (start > end)
        findings = [{
            "id": "FND-2",
            "title": "SQL Injection",
            "severity": "High",
            "confidence_label": "CONFIRMED",
            "rationale": "SQL Injection confirmed.",
            "evidence_snippet": "SQL Injection confirmed.",
            "raw_refs": [{"file": "evidence.txt", "locator": {"line_start": 10, "line_end": 5}}],
            "reproduction_steps": "Step 1: Test."
        }]
        output, res = self.run_validator(findings)
        self.assertFalse(output["validation_summary"]["all_pass"])
        self.assertGreater(output["validation_summary"]["metadata_violations_count"], 0)
        
        viol = output["violations"]["metadata_validation"][0]
        self.assertIn("raw_refs[0]", viol["rejected_metadata_fields"])
        self.assertIn("Invalid range: 10-5", viol["metadata_rejection_reasons"]["raw_refs[0]"])

    def test_grounding_isolation(self):
        # Technical token "RT5-META-99" is in the ID (metadata) but NOT in evidence or narrative.
        # Original RT5 would allow it in the report because it was in findings.json values.
        # Batch 6 RT5 should fail it.
        findings = [{
            "id": "RT5-META-99",
            "title": "SQL Injection",
            "severity": "High",
            "confidence_label": "CONFIRMED",
            "rationale": "SQL Injection confirmed.",
            "evidence_snippet": "SQL Injection confirmed.",
            "raw_refs": [{"file": "evidence.txt", "locator": {"line_start": 1, "line_end": 1}}],
            "reproduction_steps": "Step 1: Test."
        }]
        
        # Manually construct report with the metadata token
        report_path = self.test_dir / "report_final.md"
        with open(report_path, "w") as f:
            f.write("# Report\n\nFinding ID: RT5-META-99. This token should be flagged.")
            
        validator_script = "g:/shanon ai agent/cyberguard-ai/scripts/validator.py"
        out_path = self.test_dir / "validator_output.json"
        
        cmd = [
            sys.executable,
            validator_script,
            "--evidence", str(self.test_dir),
            "--out", str(out_path)
        ]
        result = subprocess.run(cmd, capture_output=True, text=True)
        
        with open(out_path, "r") as f:
            output = json.load(f)

        self.assertFalse(output["validation_summary"]["all_pass"], "Should fail because RT5-META-99 is metadata, not narrative grounding.")
        self.assertGreater(output["validation_summary"]["hallucination_violations_count"], 0)
        
        hallucination = output["violations"]["hallucinations"][0]
        self.assertEqual(hallucination["token"], "RT5-META-99")

    def tearDown(self):
        if self.test_dir.exists():
            shutil.rmtree(self.test_dir)

if __name__ == "__main__":
    unittest.main()
