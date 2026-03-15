import json
import os
import unittest
from unittest.mock import MagicMock, patch
from datetime import datetime, timezone
from ui.pipeline_bridge import get_canonical_session, session_tracker

class TestSessionAPI(unittest.TestCase):
    def setUp(self):
        # Clear tracker before each test
        session_tracker._active_sessions.clear()
        self.evidence_dir = "./test_evidence"
        os.makedirs(self.evidence_dir, exist_ok=True)
        os.environ["CG_EVIDENCE_DIR"] = self.evidence_dir

    def tearDown(self):
        import shutil
        if os.path.exists(self.evidence_dir):
            shutil.rmtree(self.evidence_dir)

    @patch("storage.database.get_db")
    def test_canonical_structure(self, mock_get_db):
        """Verify the canonical payload has all required fields."""
        mock_db = MagicMock()
        mock_get_db.return_value = mock_db
        mock_db.get_session_results.return_value = {"session": None}

        res = get_canonical_session(123)
        
        required_fields = [
            "session_id", "status", "target", "started_at", "updated_at",
            "finished_at", "current_phase", "progress", "scan_id", "pack_id",
            "findings_count", "findings_validated_count", "warnings",
            "failure_reason", "result_available", "logs"
        ]
        for field in required_fields:
            self.assertIn(field, res, f"Field {field} missing in canonical payload")
        
        self.assertEqual(res["session_id"], 123)
        self.assertEqual(res["status"], "unknown")

    @patch("storage.database.get_db")
    def test_memory_recovery(self, mock_get_db):
        """Verify memory (tracker) takes precedence for live scans."""
        mock_db = MagicMock()
        mock_get_db.return_value = mock_db
        mock_db.get_session_results.return_value = {"session": {"target": "google.com"}}

        session_tracker.set_session(1, {
            "status": "running",
            "progress": 45,
            "logs": ["Starting test..."]
        })

        res = get_canonical_session(1)
        self.assertEqual(res["status"], "running")
        self.assertEqual(res["progress"], 45)
        self.assertEqual(res["logs"], ["Starting test..."])
        self.assertEqual(res["target"], "google.com")

    @patch("storage.database.get_db")
    def test_disk_state_recovery(self, mock_get_db):
        """Verify recovery from scan_state.json when memory is lost."""
        mock_db = MagicMock()
        mock_get_db.return_value = mock_db
        mock_db.get_session_results.return_value = {"session": {"pack_id": "test_pack"}}

        # Setup disk state
        pack_path = os.path.join(self.evidence_dir, "test_pack")
        os.makedirs(pack_path, exist_ok=True)
        state_data = {
            "rt_phase": "RT3",
            "progress": 75,
            "status": "RUNNING",
            "updated_at": "2026-03-11T12:00:00Z"
        }
        with open(os.path.join(pack_path, "scan_state.json"), "w") as f:
            json.dump(state_data, f)

        res = get_canonical_session(1)
        self.assertEqual(res["current_phase"], "RT3")
        self.assertEqual(res["progress"], 75)
        self.assertEqual(res["status"], "running")
        self.assertEqual(res["updated_at"], "2026-03-11T12:00:00Z")

    @patch("storage.database.get_db")
    def test_result_recovery(self, mock_get_db):
        """Verify recovery from scan_result.json for finished scans."""
        mock_db = MagicMock()
        mock_get_db.return_value = mock_db
        mock_db.get_session_results.return_value = {"session": {"pack_id": "test_pack"}}

        pack_path = os.path.join(self.evidence_dir, "test_pack")
        os.makedirs(pack_path, exist_ok=True)
        result_data = {
            "status": "success",
            "findings_count": 12,
            "finished_at": "2026-03-11T13:00:00Z"
        }
        with open(os.path.join(pack_path, "scan_result.json"), "w") as f:
            json.dump(result_data, f)

        res = get_canonical_session(1)
        self.assertTrue(res["result_available"])
        self.assertEqual(res["findings_count"], 12)
        self.assertEqual(res["status"], "finished")
        self.assertEqual(res["progress"], 100)

    @patch("storage.database.get_db")
    def test_malformed_disk_state_resilience(self, mock_get_db):
        """Verify that malformed disk files do not crash recovery."""
        mock_db = MagicMock()
        mock_get_db.return_value = mock_db
        mock_db.get_session_results.return_value = {"session": {"pack_id": "bad_pack"}}

        pack_path = os.path.join(self.evidence_dir, "bad_pack")
        os.makedirs(pack_path, exist_ok=True)
        with open(os.path.join(pack_path, "scan_state.json"), "w") as f:
            f.write("NOT JSON")

        res = get_canonical_session(1)
        self.assertEqual(res["status"], "unknown")
        self.assertEqual(res["progress"], 0)

    @patch("storage.database.get_db")
    def test_naming_pattern_recovery(self, mock_get_db):
        """Verify pack_id recovery via naming pattern if DB/memory is missing it."""
        mock_db = MagicMock()
        mock_get_db.return_value = mock_db
        mock_db.get_session_results.return_value = {"session": {"target": "pattern.test"}}

        # Create a pack that matches naming convention: evidence_pack_*scan_{0001}
        pack_id = "evidence_pack_20260311_130000__pattern.test__scan_0001"
        pack_path = os.path.join(self.evidence_dir, pack_id)
        os.makedirs(pack_path, exist_ok=True)
        
        res = get_canonical_session(1)
        self.assertEqual(res["pack_id"], pack_id)

if __name__ == "__main__":
    unittest.main()
