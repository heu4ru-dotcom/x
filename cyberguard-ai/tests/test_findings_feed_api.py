import json
import os
import unittest
from unittest.mock import MagicMock, patch
from datetime import datetime, timezone
from ui.pipeline_bridge import get_findings_feed

class TestFindingsFeedAPI(unittest.TestCase):
    def setUp(self):
        self.evidence_dir = "./test_findings_evidence"
        os.makedirs(self.evidence_dir, exist_ok=True)
        os.environ["CG_EVIDENCE_DIR"] = self.evidence_dir

    def tearDown(self):
        import shutil
        if os.path.exists(self.evidence_dir):
            shutil.rmtree(self.evidence_dir)

    def test_active_findings_feed(self):
        """Verify active findings are pulled from DB and mapped correctly."""
        with patch("storage.database.get_db") as mock_db_getter:
            mock_db = MagicMock()
            mock_db_getter.return_value = mock_db
            
            # Mock DB findings
            mock_db.get_findings.return_value = [
                {
                    "id": 101,
                    "agent_name": "Scanner-X",
                    "finding_type": "vuln",
                    "content": json.dumps({
                        "title": "SQL Injection",
                        "severity": "High",
                        "status": "open",
                        "created_at": "2026-03-11T14:00:00Z"
                    }),
                    "timestamp": "2026-03-11T14:00:00Z"
                }
            ]
            
            feed = get_findings_feed(session_id=1, limit=10)
            self.assertEqual(len(feed), 1)
            item = feed[0]
            self.assertEqual(item["finding_id"], "101")
            self.assertEqual(item["title"], "SQL Injection")
            self.assertEqual(item["severity"], "High")
            self.assertEqual(item["source_tool"], "Scanner-X")

    def test_incremental_polling_db(self):
        """Verify after_id filters DB findings correctly."""
        with patch("storage.database.get_db") as mock_db_getter:
            mock_db = MagicMock()
            mock_db_getter.return_value = mock_db
            
            # Requesting with after_id="101"
            get_findings_feed(session_id=1, limit=10, after_id="101")
            
            # Ensure DB was called with integer after_id
            mock_db.get_findings.assert_called_with(1, limit=10, after_id=101)

    def test_disk_fallback_completed_scan(self):
        """Verify completed scan recovers findings from disk if DB is empty."""
        pack_id = "test_pack_historical"
        pack_path = os.path.join(self.evidence_dir, pack_id)
        os.makedirs(pack_path, exist_ok=True)
        
        findings_data = {
            "findings": [
                {
                    "finding_id": "uuid-1234",
                    "title": "Historical Vuln",
                    "severity": "Low",
                    "created_at": "2026-01-01T00:00:00Z"
                }
            ]
        }
        with open(os.path.join(pack_path, "findings.json"), "w") as f:
            json.dump(findings_data, f)

        with patch("storage.database.get_db") as mock_db_getter:
            mock_db = MagicMock()
            mock_db_getter.return_value = mock_db
            mock_db.get_findings.return_value = [] # DB empty
            
            # Mock canonical session to return pack_id
            with patch("ui.pipeline_bridge.get_canonical_session") as mock_canonical:
                mock_canonical.return_value = {"pack_id": pack_id}
                
                feed = get_findings_feed(session_id=5, limit=50)
                self.assertEqual(len(feed), 1)
                self.assertEqual(feed[0]["finding_id"], "uuid-1234")
                self.assertEqual(feed[0]["title"], "Historical Vuln")

    def test_deterministic_ordering(self):
        """Verify findings are ordered by created_at newest first."""
        with patch("storage.database.get_db") as mock_db_getter:
            mock_db = MagicMock()
            mock_db_getter.return_value = mock_db
            
            mock_db.get_findings.return_value = [
                {"id": 1, "content": json.dumps({"title": "Old", "created_at": "2026-03-11T10:00:00Z"}), "timestamp": "2026-03-11T10:00:00Z"},
                {"id": 2, "content": json.dumps({"title": "New", "created_at": "2026-03-11T12:00:00Z"}), "timestamp": "2026-03-11T12:00:00Z"}
            ]
            
            feed = get_findings_feed(1)
            self.assertEqual(feed[0]["title"], "New")
            self.assertEqual(feed[1]["title"], "Old")

    def test_missing_disk_artifacts_safety(self):
        """Verify API doesn't crash if findings files are missing."""
        with patch("storage.database.get_db") as mock_db_getter:
            mock_db = MagicMock()
            mock_db_getter.return_value = mock_db
            mock_db.get_findings.return_value = []
            
            with patch("ui.pipeline_bridge.get_canonical_session") as mock_canonical:
                mock_canonical.return_value = {"pack_id": "non_existent_pack"}
                
                feed = get_findings_feed(999)
                self.assertEqual(feed, []) # Should be empty but not crash

if __name__ == "__main__":
    unittest.main()
