import os
import sys
import unittest
import json
import shutil
from unittest.mock import MagicMock

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

class TestScannerManifestIngestion(unittest.TestCase):
    def setUp(self):
        self.test_pack = "tests/mock_evidence_pack"
        self.raw_dir = os.path.join(self.test_pack, "raw_outputs")
        os.makedirs(self.raw_dir, exist_ok=True)
        
        # 1. Create fake raw files
        self.files = {
            "nmap_raw_it0.txt": "Nmap scan results: port 22 open, port 80 open",
            "curl_head_raw_it0.txt": "HTTP/1.1 200 OK\nServer: Apache/2.4.41",
            "curl_get_admin_raw_it0.txt": "Admin panel: [TRUNCATED]"
        }
        
        manifest_files = []
        import hashlib
        for name, content in self.files.items():
            path = os.path.join(self.raw_dir, name)
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            
            sha256 = hashlib.sha256(content.encode()).hexdigest()
            manifest_files.append({
                "name": name,
                "tool": name.split("_")[0],
                "sha256": sha256
            })
            
        # 2. Create manifest
        self.manifest_data = {
            "target": "kf.iq",
            "iteration": 0,
            "files": manifest_files
        }
        with open(os.path.join(self.raw_dir, "manifest_it0.json"), "w", encoding="utf-8") as f:
            json.dump(self.manifest_data, f, indent=4)

    def tearDown(self):
        if os.path.exists(self.test_pack):
            shutil.rmtree(self.test_pack)

    def test_scanner_loads_from_manifest(self):
        """Verify ScannerAgent loads evidence text from manifest files."""
        from agents.scanner import ScannerAgent
        
        mock_loader = MagicMock()
        scanner = ScannerAgent(mock_loader)
        
        evidence_text = scanner.load_evidence_text(self.test_pack)
        
        # Check if all files are mentioned in the final evidence text
        for name in self.files:
            self.assertIn(f"[RAW_FILE name={name}", evidence_text)
            self.assertIn(self.files[name], evidence_text)
            
        self.assertIn("[/RAW_FILE]", evidence_text)
        self.assertGreater(len(evidence_text), 100)

    def test_scanner_fails_on_missing_manifest(self):
        """Verify ScannerAgent handles missing manifest gracefully."""
        from agents.scanner import ScannerAgent
        scanner = ScannerAgent(MagicMock())
        
        os.remove(os.path.join(self.raw_dir, "manifest_it0.json"))
        evidence = scanner.load_evidence_text(self.test_pack)
        self.assertEqual(evidence, "")

if __name__ == "__main__":
    unittest.main()
