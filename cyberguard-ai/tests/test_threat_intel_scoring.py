import os
import sys
import unittest
import logging
import time
from pathlib import Path

# Add project root to path
sys.path.append(str(Path(__file__).resolve().parents[1]))

from core.threat_intel_matcher import ThreatIntelMatcher
from core.threat_intel_core import ThreatIntelCore
from storage.database import Database

# Disable logging for tests
logging.basicConfig(level=logging.ERROR)

class TestThreatIntelScoring(unittest.TestCase):
    def setUp(self):
        # Unique test database
        self.test_db_path = f"tests/test_scoring_{int(time.time()*1000)}.db"
        self.db = Database(db_path=self.test_db_path)
        
        # Insert test data
        with self.db._get_connection() as conn:
            # record_id, source, cve_ids, cwe_ids, attack_techniques, known_exploited, severity
            conn.execute("""
                INSERT INTO threat_intel (record_id, source, cve_ids, known_exploited, severity)
                VALUES ('cisa:1', 'CISA KEV', '["CVE-2023-1111"]', 1, 'High')
            """)
            conn.execute("""
                INSERT INTO threat_intel (record_id, source, cve_ids, severity)
                VALUES ('nvd:crit', 'NVD', '["CVE-2023-2222"]', 'Critical')
            """)
            conn.execute("""
                INSERT INTO threat_intel (record_id, source, attack_techniques, severity)
                VALUES ('mitre:T1059', 'MITRE ATT&CK', '["T1059"]', 'Medium')
            """)
            conn.execute("""
                INSERT INTO threat_intel (record_id, source, cwe_ids, severity)
                VALUES ('nvd:cwe', 'NVD', '["CWE-79"]', 'Low')
            """)
            conn.commit()

        self.intel_core = ThreatIntelCore(db=self.db)
        self.matcher = ThreatIntelMatcher(intel_core=self.intel_core)

    def tearDown(self):
        time.sleep(0.1)
        if os.path.exists(self.test_db_path):
            try:
                os.remove(self.test_db_path)
                for ext in ["-shm", "-wal"]:
                    if os.path.exists(self.test_db_path + ext):
                        os.remove(self.test_db_path + ext)
            except:
                pass

    def test_base_score_exploited(self):
        """ Tests that known exploited match gets base score 100 + bonuses. """
        finding = {"cve_ids": ["CVE-2023-1111"]}
        res = self.matcher.match_finding(finding)
        # Base (100) + CVE bonus (10) = 110
        self.assertEqual(res["intel_priority_score"], 110)

    def test_base_score_severity_mapping(self):
        """ Tests severity mapping: Critical=80, High=60, Medium=40, Low=20. """
        # Critical
        res = self.matcher.match_finding({"cve_ids": ["CVE-2023-2222"]})
        self.assertEqual(res["intel_priority_score"], 90) # 80 + 10

        # Medium + Technique Bonus
        res = self.matcher.match_finding({"attack_techniques": ["T1059"]})
        self.assertEqual(res["intel_priority_score"], 45) # 40 + 5

        # Low + CWE Bonus
        res = self.matcher.match_finding({"cwe_ids": ["CWE-79"]})
        self.assertEqual(res["intel_priority_score"], 22) # 20 + 2

    def test_indicator_bonuses_stacking(self):
        """ Tests that bonuses stack correctly. """
        # Fake match with Medium severity but multiple indicators
        # We need a match that hits all three.
        with self.db._get_connection() as conn:
            conn.execute("""
                INSERT INTO threat_intel (record_id, source, cve_ids, cwe_ids, attack_techniques, severity)
                VALUES ('multi:1', 'TEST', '["CVE-MULTI"]', '["CWE-MULTI"]', '["T-MULTI"]', 'Medium')
            """)
            conn.commit()
            
        finding = {
            "cve_ids": ["CVE-MULTI"],
            "cwe_ids": ["CWE-MULTI"],
            "attack_techniques": ["T-MULTI"]
        }
        res = self.matcher.match_finding(finding)
        # Base (40) + CVE (10) + Technique (5) + CWE (2) = 57
        self.assertEqual(res["intel_priority_score"], 57)

    def test_duplicate_match_no_inflation(self):
        """ Tests that duplicate matches on same record don't inflate base score or bonus. """
        # CVE-2023-1111 is in cisa:1 which is exploited.
        # Even if matched twice, base is 100.
        finding = {"cve_ids": ["CVE-2023-1111", "CVE-2023-1111"]}
        res = self.matcher.match_finding(finding)
        self.assertEqual(res["intel_priority_score"], 110)

    def test_multiple_weaker_matches_selection(self):
        """ Tests that base score is the STRONGEST signal, not sum of severities. """
        # Hit Critical and Medium
        finding = {"cve_ids": ["CVE-2023-2222"], "attack_techniques": ["T1059"]}
        res = self.matcher.match_finding(finding)
        # Base should be Critical (80), not 80+40.
        # Bonuses: CVE (+10) + Technique (+5) = 15
        # Total: 80 + 15 = 95
        self.assertEqual(res["intel_priority_score"], 95)

    def test_determinism(self):
        """ Tests that identical inputs yield identical scores. """
        finding = {"cve_ids": ["CVE-2023-1111"], "cwe_ids": ["CWE-79"]}
        score1 = self.matcher.match_finding(finding)["intel_priority_score"]
        score2 = self.matcher.match_finding(finding)["intel_priority_score"]
        self.assertEqual(score1, score2)

    def test_safe_degradation_zero_matches(self):
        """ Tests score 0 for no hits. """
        res = self.matcher.match_finding({"title": "Nothing"})
        self.assertEqual(res["intel_priority_score"], 0)

if __name__ == "__main__":
    unittest.main()
