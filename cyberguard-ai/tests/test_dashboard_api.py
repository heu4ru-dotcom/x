import json
import os
import unittest
from unittest.mock import MagicMock, patch
from datetime import datetime, timezone
from ui.pipeline_bridge import session_tracker, list_active_summaries, list_recent_summaries

class TestDashboardAPI(unittest.TestCase):
    def setUp(self):
        # Clear tracker before each test
        session_tracker._active_sessions.clear()
        session_tracker._event_buffers.clear()
        self.evidence_dir = "./test_dashboard_evidence"
        os.makedirs(self.evidence_dir, exist_ok=True)
        os.environ["CG_EVIDENCE_DIR"] = self.evidence_dir

    def tearDown(self):
        import shutil
        if os.path.exists(self.evidence_dir):
            shutil.rmtree(self.evidence_dir)

    def test_active_scans_list(self):
        """Verify active scans appear in the active list with correct payload."""
        session_tracker.set_session(1, {
            "status": "running",
            "target": "example.com",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "current_phase": "RT1",
            "progress": 25,
            "findings_count": 2
        })
        
        active = list_active_summaries()
        self.assertEqual(len(active), 1)
        card = active[0]
        self.assertEqual(card["session_id"], 1)
        self.assertEqual(card["status"], "running")
        self.assertEqual(card["progress"], 25)
        self.assertEqual(card["findings_count"], 2)
        self.assertEqual(card["severity_hint"], "Low")

    def test_transition_active_to_recent(self):
        """Verify scan moves from active to recent upon completion."""
        # 1. Mock DB and Tracker
        with patch("storage.database.get_db") as mock_db_getter:
            mock_db = MagicMock()
            mock_db_getter.return_value = mock_db
            
            # Start active
            session_tracker.set_session(1, {"status": "running", "target": "test.com", "started_at": "2026-03-11T10:00:00Z"})
            
            # 2. Verify active list
            self.assertEqual(len(list_active_summaries()), 1)
            
            # 3. Simulate completion (remove from tracker, add to DB mock)
            session_tracker.remove_session(1)
            mock_db.get_recent_sessions.return_value = [{"id": 1, "target": "test.com", "status": "finished"}]
            # Mock get_session_results for recovery path
            mock_db.get_session_results.return_value = {
                "session": {"id": 1, "target": "test.com", "status": "finished", "start_time": "2026-03-11T10:00:00Z"},
                "findings": [],
                "report": None
            }
            
            # 4. Verify no longer in active
            self.assertEqual(len(list_active_summaries()), 0)
            
            # 5. Verify in recent
            recent = list_recent_summaries(limit=10, active_ids=[])
            self.assertEqual(len(recent), 1)
            self.assertEqual(recent[0]["session_id"], 1)
            self.assertEqual(recent[0]["status"], "finished")

    def test_no_duplicates_between_lists(self):
        """Verify that a scan present in both DB and memory only appears in active list."""
        with patch("storage.database.get_db") as mock_db_getter:
            mock_db = MagicMock()
            mock_db_getter.return_value = mock_db
            
            # Present in memory
            session_tracker.set_session(1, {"status": "running", "target": "test.com", "started_at": "2026-03-11T12:00:00Z"})
            
            # Also present in DB
            mock_db.get_recent_sessions.return_value = [{"id": 1, "target": "test.com", "status": "running"}]
            # Mock get_session_results for safety (though it should be skipped due to deduplication)
            mock_db.get_session_results.return_value = {"session": {}, "findings": [], "report": None}
            
            active_ids = session_tracker.list_active_ids()
            active = list_active_summaries()
            recent = list_recent_summaries(limit=10, active_ids=active_ids)
            
            self.assertEqual(len(active), 1)
            self.assertEqual(len(recent), 0) # Should be excluded from recent

    def test_resilience_to_missing_artifacts(self):
        """Verify recent summary builds stable payload even if scan_result.json is missing."""
        pack_id = "missing_res_pack"
        pack_path = os.path.join(self.evidence_dir, pack_id)
        os.makedirs(pack_path, exist_ok=True)
        
        with patch("storage.database.get_db") as mock_db_getter:
            mock_db = MagicMock()
            mock_db_getter.return_value = mock_db
            # Mock session record but no scan_result.json on disk
            mock_db.get_recent_sessions.return_value = [{"id": 5, "target": "broken.com", "status": "error", "pack_id": pack_id}]
            mock_db.get_session_results.return_value = {
                "session": {"id": 5, "target": "broken.com", "status": "error", "pack_id": pack_id},
                "findings": [],
                "report": None
            }
            
            recent = list_recent_summaries(limit=10)
            self.assertEqual(len(recent), 1)
            card = recent[0]
            self.assertEqual(card["session_id"], 5)
            self.assertEqual(card["result_available"], False)
            self.assertEqual(card["status"], "error")

    def test_severity_hint_logic(self):
        """Verify the advisory severity hint calculation."""
        session_tracker.set_session(1, {"findings_count": 0})
        self.assertEqual(list_active_summaries()[0]["severity_hint"], "Low")
        
        session_tracker.set_session(1, {"findings_count": 10})
        self.assertEqual(list_active_summaries()[0]["severity_hint"], "Medium")
        
        session_tracker.set_session(1, {"findings_count": 30})
        self.assertEqual(list_active_summaries()[0]["severity_hint"], "High")
        
        session_tracker.set_session(1, {"findings_count": 100})
        self.assertEqual(list_active_summaries()[0]["severity_hint"], "Critical")

if __name__ == "__main__":
    unittest.main()
