import unittest
import os
import json
import shutil
import tempfile
from core.evidence_collector import EvidenceCollector
from core import gates

class TestDiscoveryManifest(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.pack_path = os.path.join(self.test_dir, "evidence_pack_test")
        os.makedirs(os.path.join(self.pack_path, "raw_outputs"), exist_ok=True)
        self.collector = EvidenceCollector(base_dir=self.test_dir, target="test")
        self.collector.pack_path = self.pack_path # override to our temp pack

    def tearDown(self):
        shutil.rmtree(self.test_dir)

    def test_manifest_registration(self):
        # Create discovery artifact
        disc_file = os.path.join(self.pack_path, "raw_outputs", "rt0_discovered_urls.json")
        data = {"count": 5, "url_list": ["a", "b"]}
        with open(disc_file, "w") as f:
            json.dump(data, f)
        
        # Generate manifest
        self.collector.generate_manifest([], iteration=2)
        
        manifest_path = os.path.join(self.pack_path, "raw_outputs", "manifest_it2.json")
        with open(manifest_path, "r") as f:
            manifest = json.load(f)
        
        # Verify artifact is in manifest
        filenames = [f["name"] for f in manifest["files"]]
        self.assertIn("rt0_discovered_urls.json", filenames)

    def test_gate_b_with_manifested_discovery(self):
        # 1. Manifest contains discovery
        manifest = {
            "files": [{"name": "rt0_discovered_urls.json"}]
        }
        # 2. Disk contains discovery with count > 0
        disc_file = os.path.join(self.pack_path, "raw_outputs", "rt0_discovered_urls.json")
        with open(disc_file, "w") as f:
            json.dump({"count": 5}, f)
            
        metrics = {"discovery_markers": 0}
        validator_stats = {"ok": 0, "reject": 0}
        
        decision = gates.gate_decision(2, metrics, validator_stats, manifest=manifest, pack_path=self.pack_path)
        
        # Should continue because discovery exists in manifest and count > 0
        self.assertEqual(decision["action"], "CONTINUE")

    def test_gate_b_diagnostic_mismatch(self):
        # 1. Manifest does NOT contain discovery
        manifest = {"files": []}
        # 2. Disk DOES contain discovery
        disc_file = os.path.join(self.pack_path, "raw_outputs", "rt0_discovered_urls.json")
        with open(disc_file, "w") as f:
            json.dump({"count": 5}, f)
            
        metrics = {"discovery_markers": 0}
        validator_stats = {"ok": 0, "reject": 0}
        
        decision = gates.gate_decision(2, metrics, validator_stats, manifest=manifest, pack_path=self.pack_path)
        
        # Should stop with diagnostic reason
        self.assertEqual(decision["action"], "STOP")
        self.assertEqual(decision["reason"], "DISCOVERY_PRESENT_BUT_NOT_MANIFESTED")

if __name__ == "__main__":
    unittest.main()
