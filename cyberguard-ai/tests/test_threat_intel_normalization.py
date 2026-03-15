import os
import sys
from pathlib import Path

# Add project root to path
sys.path.append(str(Path(__file__).resolve().parents[1]))

import unittest
import json
import logging
from unittest.mock import patch, MagicMock
from core.threat_intel_core import ThreatIntelCore
from storage.database import Database

# Disable logging for tests
logging.basicConfig(level=logging.ERROR)

class TestThreatIntelNormalization(unittest.TestCase):
    def setUp(self):
        # Use a temporary test database with a unique name
        import time
        self.test_db_path = f"tests/test_threat_intel_norm_{int(time.time()*1000)}.db"
        self.db = Database(db_path=self.test_db_path)
        self.core = ThreatIntelCore(db=self.db)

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

    def test_normalize_record_robustness(self):
        """Tests that _normalize_record handles missing keys, nulls, and scalars."""
        raw_malformed = {
            "record_id": "test:robust1",
            "source": None,
            "severity": "CRITICAL",
            "cve_ids": "CVE-2023-1111", # Scalar where list expected
            "tags": None,
            "raw_payload": None
        }
        norm = self.core._normalize_record(raw_malformed, "Test")
        self.assertIsNotNone(norm)
        self.assertEqual(norm["severity"], "Critical")
        self.assertEqual(norm["cve_ids"], ["CVE-2023-1111"])
        self.assertEqual(norm["tags"], [])
        self.assertEqual(norm["source"], "Test") # Fallback to provided source

    def test_severity_mapping(self):
        """Tests canonical severity mapping."""
        source_levels = ["Critical", "high", "MEDIUM", "low", "Info", "unknown"]
        expected = ["Critical", "High", "Medium", "Low", "Informational", None]
        
        for sl, exp in zip(source_levels, expected):
            raw = {"record_id": f"s:{sl}", "severity": sl}
            norm = self.core._normalize_record(raw, "Test")
            self.assertEqual(norm["severity"], exp, f"Failed for {sl}")

    def test_skip_malformed_record(self):
        """Tests that records missing record_id are skipped with a warning."""
        raw_no_id = {"title": "No ID Record"}
        norm = self.core._normalize_record(raw_no_id, "Test")
        self.assertIsNone(norm)

    def test_query_stability_with_malformed_stored_data(self):
        """Tests that malformed JSON in DB doesn't crash the query helper."""
        # Manually insert malformed JSON into the DB
        with self.db._get_connection() as conn:
            conn.execute("""
                INSERT INTO threat_intel (record_id, source, cve_ids)
                VALUES ('malformed1', 'Test', 'this is not json')
            """)
            conn.commit()
        
        # Querying should not crash and should return empty list for cve_ids
        res = self.core.query_intel({"source": "Test"})
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["cve_ids"], [])

    def test_mixed_source_canonical_shape(self):
        """Tests that records from different sources follow the same shape."""
        cisa_raw = {
            "record_id": "cisa:1",
            "cve_ids": ["CVE-1"],
            "known_exploited": True
        }
        mitre_raw = {
            "record_id": "mitre:T1",
            "attack_techniques": ["T1"]
        }
        
        norm_cisa = self.core._normalize_record(cisa_raw, "CISA")
        norm_mitre = self.core._normalize_record(mitre_raw, "MITRE")
        
        self.assertEqual(norm_cisa.keys(), norm_mitre.keys())
        self.assertEqual(norm_mitre["known_exploited"], False) # Default
        self.assertEqual(norm_cisa["attack_techniques"], []) # Default

    def test_empty_database_returns_empty_results(self):
        """Tests that empty DB state is handled safely."""
        self.assertEqual(self.core.query_intel({"cve_id": "CVE-999"}), [])
        self.assertEqual(self.core.query_by_exploited(), [])

if __name__ == "__main__":
    unittest.main()
