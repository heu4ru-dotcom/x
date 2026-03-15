import os
import sys
from pathlib import Path

# Add project root to path
sys.path.append(str(Path(__file__).resolve().parents[1]))

import unittest
import json
from unittest.mock import patch, MagicMock
from core.threat_intel_core import ThreatIntelCore
from storage.database import Database

class TestThreatIntelCore(unittest.TestCase):
    def setUp(self):
        # Use a temporary test database with a unique name for this run
        import time
        self.test_db_path = f"tests/test_threat_intel_{int(time.time()*1000)}.db"
        self.db = Database(db_path=self.test_db_path)
        self.core = ThreatIntelCore(db=self.db)

    def tearDown(self):
        # Allow some time for SQLite to release the file
        import time
        time.sleep(0.1)
        if os.path.exists(self.test_db_path):
            try:
                os.remove(self.test_db_path)
                # Also remove WAL files if they exist
                for ext in ["-shm", "-wal"]:
                    if os.path.exists(self.test_db_path + ext):
                        os.remove(self.test_db_path + ext)
            except:
                pass

    @patch('requests.get')
    def test_cisa_kev_normalization(self, mock_get):
        """Tests that CISA KEV data is correctly fetched and normalized."""
        mock_data = {
            "vulnerabilities": [
                {
                    "cveID": "CVE-2023-23397",
                    "vulnerabilityName": "Microsoft Outlook Elevation of Privilege Vulnerability",
                    "shortDescription": "Microsoft Outlook contains an elevation of privilege vulnerability.",
                    "dateAdded": "2023-03-14",
                    "dueDate": "2023-03-28",
                    "cwes": "CWE-20"
                }
            ]
        }
        mock_get.return_value.json.return_value = mock_data
        mock_get.return_value.status_code = 200

        records = self.core.fetch_cisa_kev()
        self.assertEqual(len(records), 1)
        r = records[0]
        self.assertEqual(r["record_id"], "cisa_kev:CVE-2023-23397")
        self.assertEqual(r["source"], "CISA KEV")
        self.assertTrue(r["known_exploited"])
        self.assertIn("CVE-2023-23397", r["cve_ids"])

    @patch('requests.get')
    def test_mitre_attack_normalization(self, mock_get):
        """Tests that MITRE ATT&CK techniques are correctly normalized."""
        mock_data = {
            "objects": [
                {
                    "type": "attack-pattern",
                    "id": "attack-pattern--00d740a0-5758-48bc-b175-ce4435cb8c0a",
                    "name": "SQL Injection",
                    "description": "Adversaries may use SQL injection...",
                    "external_references": [
                        {"source_name": "mitre-attack", "external_id": "T1190"}
                    ],
                    "created": "2017-05-31T00:00:00Z",
                    "modified": "2020-03-27T00:00:00Z"
                }
            ]
        }
        mock_get.return_value.json.return_value = mock_data
        mock_get.return_value.status_code = 200

        records = self.core.fetch_mitre_attack()
        self.assertEqual(len(records), 1)
        r = records[0]
        self.assertEqual(r["record_id"], "mitre:T1190")
        self.assertEqual(r["source"], "MITRE ATT&CK")
        self.assertIn("T1190", r["attack_techniques"])

    def test_upsert_replace_logic(self):
        """Tests that duplicate record_ids result in an update (replace)."""
        record1 = {
            "record_id": "test:id1",
            "title": "Version 1",
            "source": "test"
        }
        self.db.upsert_threat_intel([record1])
        
        # Verify first entry
        res = self.db.query_threat_intel({"known_exploited": False}) # dummy filter to get all
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["title"], "Version 1")

        # Upsert same ID with different title
        record2 = {
            "record_id": "test:id1",
            "title": "Version 2",
            "source": "test"
        }
        self.db.upsert_threat_intel([record2])
        
        # Verify update
        res2 = self.db.query_threat_intel({})
        self.assertEqual(len(res2), 1)
        self.assertEqual(res2[0]["title"], "Version 2")

    def test_query_helpers(self):
        """Tests query helpers for CVE, CWE, and ATT&CK."""
        records = [
            {
                "record_id": "r1",
                "cve_ids": ["CVE-1"],
                "cwe_ids": ["CWE-1"],
                "attack_techniques": ["T1"]
            },
            {
                "record_id": "r2",
                "cve_ids": ["CVE-2"],
                "known_exploited": True
            }
        ]
        self.db.upsert_threat_intel(records)
        
        self.assertEqual(len(self.core.query_by_cve("CVE-1")), 1)
        self.assertEqual(len(self.core.query_by_cwe("CWE-1")), 1)
        self.assertEqual(len(self.core.query_by_attack_technique("T1")), 1)
        self.assertEqual(len(self.core.query_by_exploited()), 1)

    @patch('requests.get')
    def test_safe_degradation(self, mock_get):
        """Tests that one source failure doesn't break the sync orchestration."""
        # Mock first failure, then success
        mock_get.side_effect = [Exception("Network Error"), MagicMock(json=lambda: {"vulnerabilities": []}, status_code=200)]
        
        # We need to mock nvd_recent and fetch_mitre_attack too if we use sync_all
        with patch.object(self.core, 'fetch_nvd_recent', return_value=[]), \
             patch.object(self.core, 'fetch_mitre_attack', return_value=[]):
            
            stats = self.core.sync_all()
            self.assertEqual(stats["cisa_kev"]["status"], "failed")
            self.assertEqual(stats["owasp"]["status"], "success")

if __name__ == "__main__":
    unittest.main()
