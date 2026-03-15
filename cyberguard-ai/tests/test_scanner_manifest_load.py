import os
import sys
import unittest
import json
import shutil
from unittest.mock import MagicMock

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

class TestScannerManifestLoad(unittest.TestCase):
    def setUp(self):
        self.test_pack = os.path.abspath("tests/test_pack_m11")
        self.raw_dir = os.path.join(self.test_pack, "raw_outputs")
        os.makedirs(self.raw_dir, exist_ok=True)
        
        # 1. Create fake raw file
        self.raw_file = "nmap_raw_it0.txt"
        self.content = "Nmap scan: port 80 is open"
        with open(os.path.join(self.raw_dir, self.raw_file), "w", encoding="utf-8") as f:
            f.write(self.content)
            
        # 2. Create manifest
        import hashlib
        sha256 = hashlib.sha256(self.content.encode()).hexdigest()
        self.manifest_path = os.path.join(self.raw_dir, "manifest_it0.json")
        self.manifest_data = {
            "target": "kf.iq",
            "iteration": 0,
            "files": [
                {
                    "name": self.raw_file,
                    "tool": "nmap",
                    "sha256": sha256
                }
            ]
        }
        with open(self.manifest_path, "w", encoding="utf-8") as f:
            json.dump(self.manifest_data, f, indent=4)

    def tearDown(self):
        if os.path.exists(self.test_pack):
            shutil.rmtree(self.test_pack)

    def test_scanner_loads_with_memory_propagation(self):
        """Verify ScannerAgent loads evidence when pack_path is in memory."""
        from agents.scanner import ScannerAgent
        from core.latent_mas import WorkingMemory
        
        mock_loader = MagicMock()
        scanner = ScannerAgent(mock_loader)
        
        # Simulate memory propagation
        mem = WorkingMemory(
            kv_caches=[],
            input_context="Initial Context",
            narrative="Starting...",
            structured_findings=[],
            latent_steps=0,
            pack_path=self.test_pack,
            manifest_path=self.manifest_path
        )
        
        # This should NOT raise RuntimeError because paths are present
        try:
            scanner.generate_latent_thoughts("Test task", previous_memory=mem)
            
            # Verify memory was updated with loaded evidence
            self.assertIn(self.content, scanner.working_memory.input_context)
            self.assertIn(f"[RAW_FILE name={self.raw_file}", scanner.working_memory.input_context)
            
        except RuntimeError as e:
            self.fail(f"ScannerAgent raised RuntimeError unexpectedly: {e}")

    def test_scanner_fails_without_metadata(self):
        """Verify ScannerAgent fails-closed if pack_path is missing."""
        from agents.scanner import ScannerAgent
        from core.latent_mas import WorkingMemory
        
        scanner = ScannerAgent(MagicMock())
        mem = WorkingMemory(
            kv_caches=[],
            input_context="Initial Context",
            narrative="Starting...",
            structured_findings=[],
            latent_steps=0
            # pack_path is MISSING
        )
        
        with self.assertRaises(RuntimeError) as cm:
            scanner.generate_latent_thoughts("Test task", previous_memory=mem)
        
        self.assertIn("Missing evidence pack path metadata", str(cm.exception))

if __name__ == "__main__":
    unittest.main()
