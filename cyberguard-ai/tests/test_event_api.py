import json
import os
import unittest
import uuid
from unittest.mock import MagicMock, patch
from datetime import datetime, timezone
from ui.pipeline_bridge import session_tracker, get_canonical_session

class TestEventAPI(unittest.TestCase):
    def setUp(self):
        # Clear tracker before each test
        session_tracker._active_sessions.clear()
        session_tracker._event_buffers.clear()
        self.evidence_dir = "./test_events_evidence"
        os.makedirs(self.evidence_dir, exist_ok=True)
        os.environ["CG_EVIDENCE_DIR"] = self.evidence_dir

    def tearDown(self):
        import shutil
        if os.path.exists(self.evidence_dir):
            shutil.rmtree(self.evidence_dir)

    def test_event_emission_and_buffering(self):
        """Verify events are buffered in memory correctly."""
        session_tracker.set_session(1, {"pack_id": "test_pack"})
        
        session_tracker.emit_event(1, "test_start", "RT0", "Initial event")
        session_tracker.emit_event(1, "test_step", "RT1", "Second event", severity="INFO")
        
        events = session_tracker.get_session_events(1)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["type"], "test_start")
        self.assertEqual(events[1]["type"], "test_step")
        self.assertEqual(events[1]["severity"], "INFO")

    def test_event_ordering_and_limit(self):
        """Verify monotonic ordering and limit constraints."""
        session_tracker.set_session(1, {"pack_id": "limit_pack"})
        
        for i in range(10):
            session_tracker.emit_event(1, "step", "RT1", f"Event {i}")
            
        events = session_tracker.get_session_events(1, limit=5)
        self.assertEqual(len(events), 5)
        self.assertEqual(events[0]["message"], "Event 5")
        self.assertEqual(events[-1]["message"], "Event 9")

    def test_after_id_filtering(self):
        """Verify incremental polling via after_id."""
        session_tracker.set_session(1, {"pack_id": "filter_pack"})
        
        session_tracker.emit_event(1, "ev1", "RT1", "First")
        events1 = session_tracker.get_session_events(1)
        after_id = events1[0]["event_id"]
        
        session_tracker.emit_event(1, "ev2", "RT1", "Second")
        session_tracker.emit_event(1, "ev3", "RT1", "Third")
        
        events2 = session_tracker.get_session_events(1, after_id=after_id)
        self.assertEqual(len(events2), 2)
        self.assertEqual(events2[0]["message"], "Second")
        self.assertEqual(events2[1]["message"], "Third")

    def test_disk_persistence_and_recovery(self):
        """Verify events are persisted to disk and recovered best-effort."""
        pack_id = "disk_pack"
        pack_path = os.path.join(self.evidence_dir, pack_id)
        os.makedirs(pack_path, exist_ok=True)
        
        session_tracker.set_session(1, {"pack_id": pack_id})
        session_tracker.emit_event(1, "p1", "RT1", "Persisted")
        
        # Verify file exists
        events_file = os.path.join(pack_path, "scan_events.json")
        self.assertTrue(os.path.exists(events_file))
        
        # Clear memory and recover
        session_tracker.remove_session(1)
        
        # Mock get_canonical_session to return pack_id for recovery
        with patch("ui.pipeline_bridge.get_canonical_session") as mock_can:
            mock_can.return_value = {"pack_id": pack_id}
            events = session_tracker.get_session_events(1)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["message"], "Persisted")

    def test_damaged_file_resilience(self):
        """Verify that damaged event lines are skipped safely."""
        pack_id = "damaged_pack"
        pack_path = os.path.join(self.evidence_dir, pack_id)
        os.makedirs(pack_path, exist_ok=True)
        
        events_file = os.path.join(pack_path, "scan_events.json")
        with open(events_file, "w") as f:
            f.write(json.dumps({"message": "Valid"}) + "\n")
            f.write("DAMAGED LINE\n")
            f.write(json.dumps({"message": "Still Valid"}) + "\n")
            
        with patch("ui.pipeline_bridge.get_canonical_session") as mock_can:
            mock_can.return_value = {"pack_id": pack_id}
            events = session_tracker.get_session_events(1)
            self.assertEqual(len(events), 2)
            self.assertEqual(events[0]["message"], "Valid")
            self.assertEqual(events[1]["message"], "Still Valid")

if __name__ == "__main__":
    unittest.main()
