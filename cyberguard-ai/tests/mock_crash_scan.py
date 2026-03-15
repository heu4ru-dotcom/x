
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
def mock_init(self, base_dir="evidence_packs_test"):
    orig_init(self, base_dir=base_dir)
    print(f"MOCK_PACK_PATH: {self.pack_path}")

with patch('core.evidence_collector.EvidenceCollector.__init__', mock_init):
    with patch('core.latent_mas.LatentMAS.sequential_collaboration') as mock_collab:
        mock_collab.side_effect = Exception("PLANNER_EXPLOSION")
        try:
            run_deep_scan_with_evidence("127.0.0.1")
        except SystemExit:
            pass
        except Exception as e:
            print(f"Caught top-level: {e}")
