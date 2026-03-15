import unittest
import json
import os
from unittest.mock import MagicMock, patch
from core.evidence_engine import EvidenceEngine
from core.attack_engine import AttackEngine
from core.attack_models import AttackCandidate, AttackSignal

class TestRT3Contract(unittest.TestCase):
    def setUp(self):
        self.mock_ctx = MagicMock()
        self.mock_ctx.target = "http://localhost"
        self.mock_ctx.pack_path = "tmp_test_pack"
        self.mock_ctx.collector = MagicMock()
        self.mock_ctx.telemetry = MagicMock()
        self.mock_ctx.scanner = MagicMock()
        self.mock_ctx.evidence_log = []
        
        # Ensure directory exists for collector
        os.makedirs(os.path.join(self.mock_ctx.pack_path, "raw_outputs"), exist_ok=True)
        
        self.evidence_engine = EvidenceEngine(self.mock_ctx)
        self.attack_engine = AttackEngine(self.mock_ctx)

    def test_evidence_ingestion_with_task_id(self):
        # 1. Create a mocked evidence record with task_id (the fix)
        evidence = [{
            "tool": "attack_engine",
            "phase": "RT3",
            "type": "sqli",
            "stdout": "confirmed vuln",
            "task_id": "atk_1_test_param"
        }]
        
        # 2. This should NOT raise KeyError
        try:
            self.evidence_engine.ingest_evidence(evidence, iteration=3)
        except KeyError as e:
            self.fail(f"EvidenceEngine raised KeyError for {e} even with fix applied")

    def test_evidence_ingestion_fallback_guard(self):
        # 1. Create a legacy/malformed evidence record MISSING task_id
        evidence = [{
            "tool": "legacy_tool",
            "phase": "RT3",
            "type": "unknown",
            "stdout": "raw output"
        }]
        
        # 2. This should NOT raise KeyError due to the fallback guard
        try:
            with self.assertLogs('core.evidence_engine', level='WARNING') as cm:
                self.evidence_engine.ingest_evidence(evidence, iteration=3)
                self.assertTrue(any("RT3_EVIDENCE_MISSING_TASK_ID_FALLBACK" in output for output in cm.output))
        except KeyError as e:
            self.fail(f"EvidenceEngine raised KeyError for {e} instead of using fallback guard")

    def tearDown(self):
        import shutil
        if os.path.exists(self.mock_ctx.pack_path):
            shutil.rmtree(self.mock_ctx.pack_path)

if __name__ == "__main__":
    unittest.main()
