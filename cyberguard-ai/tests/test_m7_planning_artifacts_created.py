import os
import json
import shutil
import unittest
from core.evidence_collector import EvidenceCollector

class TestPlanningArtifacts(unittest.TestCase):
    def setUp(self):
        self.pack_name = "test_audit_pack"
        # Force a specific pack path for testing
        self.collector = EvidenceCollector()
        self.collector.pack_name = self.pack_name
        self.collector.pack_path = os.path.join("evidence_packs", self.pack_name)
        if os.path.exists(self.collector.pack_path):
            shutil.rmtree(self.collector.pack_path)
        os.makedirs(os.path.join(self.collector.pack_path, "planning"), exist_ok=True)

    def tearDown(self):
        if os.path.exists(self.collector.pack_path):
            shutil.rmtree(self.collector.pack_path)

    def test_mandatory_artifact_creation(self):
        """Verify that all 3 planning artifacts are created even if empty."""
        # Scenario: Empty/None planning data
        self.collector.collect_planning_data(None, iteration=0)
        self.collector.collect_kb_hits(None, iteration=0)
        
        planning_dir = os.path.join(self.collector.pack_path, "planning")
        files = [
            "planning_plan_it0.json",
            "planning_hypotheses_it0.json",
            "kb_hits_it0.json"
        ]
        
        for filename in files:
            path = os.path.join(planning_dir, filename)
            self.assertTrue(os.path.exists(path), f"{filename} missing")
            
            # Verify valid JSON
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.assertIsNotNone(data)

    def test_artifact_content_defaults(self):
        """Verify the deterministic defaults for empty artifacts."""
        self.collector.collect_planning_data({}, iteration=0)
        self.collector.collect_kb_hits([], iteration=0)
        
        planning_dir = os.path.join(self.collector.pack_path, "planning")
        
        # Plan default
        with open(os.path.join(planning_dir, "planning_plan_it0.json"), 'r', encoding='utf-8') as f:
            data = json.load(f)
            self.assertEqual(data["next_actions"], [])
            
        # KB Hits default
        with open(os.path.join(planning_dir, "kb_hits_it0.json"), 'r', encoding='utf-8') as f:
            data = json.load(f)
            self.assertEqual(data, [])

if __name__ == "__main__":
    unittest.main()
