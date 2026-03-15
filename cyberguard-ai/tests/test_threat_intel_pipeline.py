import os
import sys
import json
import logging
import unittest
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

# Add project root to path
sys.path.append(str(Path(__file__).resolve().parents[1]))

from core.evidence_engine import EvidenceEngine
from core.threat_intel_core import ThreatIntelCore
from storage.database import Database

# Disable logging for tests
logging.basicConfig(level=logging.ERROR)

class TestThreatIntelPipeline(unittest.TestCase):
    def setUp(self):
        # Unique test database
        self.test_db_path = f"tests/test_pipeline_{int(time.time()*1000)}.db"
        self.db = Database(db_path=self.test_db_path)
        
        # Insert test data
        with self.db._get_connection() as conn:
            conn.execute("""
                INSERT INTO threat_intel (record_id, source, cve_ids, known_exploited, severity)
                VALUES ('cisa:1', 'CISA KEV', '["CVE-2023-1111"]', 1, 'High')
            """)
            conn.commit()

        # Mock ExecutionContext
        self.ctx = MagicMock()
        self.ctx.target = "test.local"
        self.ctx.pack_path = "tests/test_pack"
        self.ctx.telemetry = MagicMock()
        self.ctx.collector = MagicMock()
        self.ctx.collector.pack_path = "tests/test_pack"
        self.ctx.attack_graph = None
        
        # Findings to finalize
        self.ctx.all_claims = [
            {
                "title": "Vulnerable Finding",
                "confidence": "CONFIRMED",
                "cve_ids": ["CVE-2023-1111"],
                "evidence_quotes": ["quote"],
                "raw_refs": [{"file": "f.txt", "locator": {"line_start": 1, "line_end": 1}}]
            },
            {
                "title": "Safe Finding",
                "confidence": "LEAD"
            }
        ]

        # Patch ThreatIntelCore in both places to be sure
        test_core = ThreatIntelCore(db=self.db)
        self.patch1 = patch('core.threat_intel_core.ThreatIntelCore', return_value=test_core)
        self.patch2 = patch('core.threat_intel_matcher.ThreatIntelCore', return_value=test_core)
        
        self.patch1.start()
        self.patch2.start()

        self.engine = EvidenceEngine(self.ctx)

    def tearDown(self):
        patch.stopall()
        time.sleep(0.1)
        if os.path.exists(self.test_db_path):
            try:
                os.remove(self.test_db_path)
                for ext in ["-shm", "-wal"]:
                    if os.path.exists(self.test_db_path + ext):
                        os.remove(self.test_db_path + ext)
            except:
                pass

    def test_finalize_findings_enrichment(self):
        """ Tests that _finalize_findings enriches findings with local intel. """
        result = self.engine._finalize_findings()
        all_findings = result["all"]
        
        vulnerable = next(f for f in all_findings if "Vulnerable" in f["title"])
        
        self.assertEqual(vulnerable["intel_match_count"], 1)
        self.assertEqual(vulnerable["intel_matches"], ["cisa:1"])
        self.assertTrue(vulnerable["known_exploited_match"])
        self.assertEqual(vulnerable["intel_priority_hint"], "Exploited")

        safe = next(f for f in all_findings if "Safe" in f["title"])
        self.assertEqual(safe["intel_match_count"], 0)
        self.assertEqual(safe["intel_matches"], [])

    def test_non_fatal_enrichment_failure(self):
        """ Tests that matcher exception does not break finalization. """
        with patch('core.threat_intel_matcher.ThreatIntelMatcher.match_finding', side_effect=Exception("Matcher Boom")):
            result = self.engine._finalize_findings()
            # Flow should complete despite error
            self.assertEqual(len(result["all"]), 2)
            
    def test_stable_output_repeated_runs(self):
        """ Tests that repeated runs produce identical enrichment. """
        res1 = self.engine._finalize_findings()["all"]
        res2 = self.engine._finalize_findings()["all"]
        
        # Compare just the intel fields
        for f1, f2 in zip(res1, res2):
            self.assertEqual(f1["intel_matches"], f2["intel_matches"])
            self.assertEqual(f1["intel_priority_hint"], f2["intel_priority_hint"])

    def test_empty_intel_db_pipeline(self):
        """ Tests pipeline stability with empty intel database. """
        # Clear test data
        with self.db._get_connection() as conn:
            conn.execute("DELETE FROM threat_intel")
            conn.commit()
            
        result = self.engine._finalize_findings()
        all_findings = result["all"]
        for f in all_findings:
            self.assertEqual(f["intel_match_count"], 0)

    def test_no_indicator_finding(self):
        """ Tests finding with no CVE/CWE indicators serializes cleanly. """
        self.ctx.all_claims = [{"title": "No Indicator", "confidence": "LEAD"}]
        result = self.engine._finalize_findings()
        finding = result["all"][0]
        self.assertIn("intel_matches", finding)
        self.assertEqual(finding["intel_matches"], [])

if __name__ == "__main__":
    unittest.main()
