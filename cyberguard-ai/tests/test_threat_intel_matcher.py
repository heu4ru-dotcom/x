import os
import sys
from pathlib import Path

# Add project root to path
sys.path.append(str(Path(__file__).resolve().parents[1]))

import unittest
import logging
from unittest.mock import patch, MagicMock
from core.threat_intel_matcher import ThreatIntelMatcher
from storage.database import Database

# Disable logging for tests
logging.basicConfig(level=logging.ERROR)

class TestThreatIntelMatcher(unittest.TestCase):
    def setUp(self):
        # Use a temporary test database
        import time
        self.test_db_path = f"tests/test_matcher_{int(time.time()*1000)}.db"
        self.db = Database(db_path=self.test_db_path)
        
        # Insert test data
        with self.db._get_connection() as conn:
            conn.execute("""
                INSERT INTO threat_intel (record_id, source, cve_ids, cwe_ids, attack_techniques, known_exploited, severity)
                VALUES ('cisa:1', 'CISA KEV', '["CVE-2023-0001"]', '[]', '[]', 1, 'High')
            """)
            conn.execute("""
                INSERT INTO threat_intel (record_id, source, cve_ids, cwe_ids, attack_techniques, known_exploited, severity)
                VALUES ('nvd:1', 'NVD', '["CVE-2023-0001"]', '["CWE-79"]', '[]', 0, 'Medium')
            """)
            conn.execute("""
                INSERT INTO threat_intel (record_id, source, cve_ids, cwe_ids, attack_techniques, known_exploited, severity)
                VALUES ('mitre:T1059', 'MITRE ATT&CK', '[]', '[]', '["T1059"]', 0, 'Informational')
            """)
            conn.commit()

        from core.threat_intel_core import ThreatIntelCore
        self.intel_core = ThreatIntelCore(db=self.db)
        self.matcher = ThreatIntelMatcher(intel_core=self.intel_core)

    def tearDown(self):
        import time
        time.sleep(0.1)
        if os.path.exists(self.test_db_path):
            try:
                os.remove(self.test_db_path)
                for ext in ["-shm", "-wal"]:
                    if os.path.exists(self.test_db_path + ext):
                        os.remove(self.test_db_path + ext)
            except:
                pass

    def test_cve_match(self):
        """ Tests exact CVE matching and enrichment. """
        finding = {"title": "Test Finding", "cve_ids": ["CVE-2023-0001"]}
        enriched = self.matcher.match_finding(finding)
        
        self.assertEqual(enriched["intel_match_count"], 2)
        self.assertIn("cisa:1", enriched["intel_matches"])
        self.assertIn("nvd:1", enriched["intel_matches"])
        self.assertTrue(enriched["known_exploited_match"])
        self.assertEqual(enriched["intel_priority_hint"], "Exploited")

    def test_cwe_match(self):
        """ Tests exact CWE matching. """
        finding = {"title": "XSS Finding", "cwe_ids": ["CWE-79"]}
        enriched = self.matcher.match_finding(finding)
        
        self.assertEqual(enriched["intel_match_count"], 1)
        self.assertIn("nvd:1", enriched["intel_matches"])

    def test_attack_match(self):
        """ Tests exact ATT&CK mapping. """
        finding = {"title": "Cmd Execution", "attack_techniques": ["T1059"]}
        enriched = self.matcher.match_finding(finding)
        
        self.assertEqual(enriched["intel_match_count"], 1)
        self.assertIn("mitre:T1059", enriched["intel_matches"])

    def test_duplicate_intel_hits_deduplication(self):
        """ Tests that multiple indicators matching same record don't inflate counts. """
        # Record nvd:1 has both CVE-2023-0001 and CWE-79
        finding = {
            "title": "Combined", 
            "cve_ids": ["CVE-2023-0001"], 
            "cwe_ids": ["CWE-79"]
        }
        enriched = self.matcher.match_finding(finding)
        
        # Matches: cisa:1 (via CVE), nvd:1 (via CVE), nvd:1 (via CWE) -> unique (cisa:1, nvd:1)
        self.assertEqual(enriched["intel_match_count"], 2)

    def test_deterministic_output_ordering(self):
        """ Tests mixed-source order is stable. """
        finding = {"cve_ids": ["CVE-2023-0001"]}
        enriched = self.matcher.match_finding(finding)
        
        # unique_matches should be sorted by record_id (cisa:1 < nvd:1)
        self.assertEqual(enriched["intel_matches"], ["cisa:1", "nvd:1"])

    def test_safe_degradation(self):
        """ Tests that malformed or non-matching findings return zero matches. """
        sparse_finding = {"title": "Nothing"}
        res = self.matcher.match_finding(sparse_finding)
        self.assertEqual(res["intel_match_count"], 0)
        self.assertEqual(res["intel_matches"], [])

    def test_empty_intel_db(self):
        """ Tests behavior with empty database. """
        import time
        empty_db_path = f"tests/test_empty_{int(time.time()*1000)}.db"
        empty_db = Database(db_path=empty_db_path)
        from core.threat_intel_core import ThreatIntelCore
        empty_core = ThreatIntelCore(db=empty_db)
        empty_matcher = ThreatIntelMatcher(intel_core=empty_core)
        
        finding = {"cve_ids": ["CVE-2023-0001"]}
        res = empty_matcher.match_finding(finding)
        self.assertEqual(res["intel_match_count"], 0)
        
        # Explicit cleanup for Windows
        import time
        time.sleep(0.1)
        if os.path.exists(empty_db_path):
            try:
                os.remove(empty_db_path)
                for ext in ["-shm", "-wal"]:
                    if os.path.exists(empty_db_path + ext):
                        os.remove(empty_db_path + ext)
            except:
                pass

if __name__ == "__main__":
    unittest.main()
