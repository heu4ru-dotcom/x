import json
import unittest
from unittest.mock import MagicMock, patch
from datetime import datetime, timezone
from ui.pipeline_bridge import get_session_alerts, session_tracker

class TestAlertsAPI(unittest.TestCase):
    def setUp(self):
        # Clear tracker before each test
        session_tracker._active_sessions.clear()
        session_tracker._event_buffers.clear()

    def test_finding_alert_harvesting(self):
        """Verify High/Critical findings produce alerts."""
        with patch("ui.pipeline_bridge.get_findings_feed") as mock_feed:
            mock_feed.return_value = [
                {
                    "finding_id": "1",
                    "title": "SQL Injection",
                    "severity": "Critical",
                    "summary": "Database breach",
                    "created_at": "2026-03-11T14:00:00Z",
                    "source_tool": "Scanner-X",
                    "intel_priority_score": 0,
                    "known_exploited_match": False,
                    "type": "vuln"
                },
                {
                    "finding_id": "2",
                    "title": "Low Signal",
                    "severity": "Low",
                    "summary": "Nothing burger",
                    "created_at": "2026-03-11T14:05:00Z",
                    "source_tool": "Scanner-Y",
                    "intel_priority_score": 0,
                    "known_exploited_match": False,
                    "type": "info"
                }
            ]
            
            # Mock events (empty)
            with patch("ui.pipeline_bridge.session_tracker.get_session_events") as mock_events:
                mock_events.return_value = []
                
                alerts = get_session_alerts(session_id=1)
                self.assertEqual(len(alerts), 1)
                self.assertEqual(alerts[0]["finding_id"], "1")
                self.assertEqual(alerts[0]["severity"], "Critical")
                self.assertIn("Critical Finding", alerts[0]["title"])

    def test_event_alert_harvesting(self):
        """Verify scan_failed and major warnings produce alerts."""
        # Mock findings (empty)
        with patch("ui.pipeline_bridge.get_findings_feed") as mock_feed:
            mock_feed.return_value = []
            
            # Mock failure event
            with patch("ui.pipeline_bridge.session_tracker.get_session_events") as mock_events:
                mock_events.return_value = [
                    {
                        "event_id": "e1",
                        "type": "scan_failed",
                        "ts": "2026-03-11T14:10:00Z",
                        "message": "Engine crashed",
                        "phase": "RT1",
                        "severity": "critical"
                    }
                ]
                
                alerts = get_session_alerts(session_id=1)
                self.assertEqual(len(alerts), 1)
                self.assertEqual(alerts[0]["type"], "scan_failure")
                self.assertEqual(alerts[0]["severity"], "Critical")
                self.assertEqual(alerts[0]["message"], "Engine crashed")

    def test_intel_priority_alerts(self):
        """Verify high intel priority produces alerts regardless of severity."""
        with patch("ui.pipeline_bridge.get_findings_feed") as mock_feed:
            mock_feed.return_value = [
                {
                    "finding_id": "3",
                    "title": "Intel Signal",
                    "severity": "Medium",
                    "summary": "High intel priority",
                    "created_at": "2026-03-11T14:20:00Z",
                    "source_tool": "IntelMatcher",
                    "intel_priority_score": 85,
                    "known_exploited_match": False,
                    "type": "intel"
                }
            ]
            with patch("ui.pipeline_bridge.session_tracker.get_session_events") as mock_events:
                mock_events.return_value = []
                
                alerts = get_session_alerts(session_id=1)
                self.assertEqual(len(alerts), 1)
                self.assertEqual(alerts[0]["finding_id"], "3")
                self.assertEqual(alerts[0]["intel_priority_score"], 85)

    def test_known_exploited_alerts(self):
        """Verify known exploited matches produce alerts."""
        with patch("ui.pipeline_bridge.get_findings_feed") as mock_feed:
            mock_feed.return_value = [
                {
                    "finding_id": "4",
                    "title": "Exploited Vuln",
                    "severity": "Medium",
                    "summary": "Matches CISA KEV",
                    "created_at": "2026-03-11T14:30:00Z",
                    "source_tool": "Scanner-X",
                    "intel_priority_score": 0,
                    "known_exploited_match": True,
                    "type": "vuln"
                }
            ]
            with patch("ui.pipeline_bridge.session_tracker.get_session_events") as mock_events:
                mock_events.return_value = []
                
                alerts = get_session_alerts(session_id=1)
                self.assertEqual(len(alerts), 1)
                self.assertTrue(alerts[0]["known_exploited_match"])

    def test_deterministic_ordering(self):
        """Verify alerts are newest first."""
        with patch("ui.pipeline_bridge.get_findings_feed") as mock_feed:
            mock_feed.return_value = [
                {"finding_id": "f1", "title": "Old", "severity": "High", "created_at": "2026-03-11T10:00:00Z", "source_tool": "X", "intel_priority_score": 0, "known_exploited_match": False, "summary": "X", "type": "v"},
            ]
            with patch("ui.pipeline_bridge.session_tracker.get_session_events") as mock_events:
                mock_events.return_value = [
                    {"event_id": "e1", "type": "scan_failed", "ts": "2026-03-11T12:00:00Z", "message": "Newer failure", "severity": "critical"}
                ]
                
                alerts = get_session_alerts(session_id=1)
                self.assertEqual(len(alerts), 2)
                self.assertEqual(alerts[0]["type"], "scan_failure") # Newer
                self.assertEqual(alerts[1]["type"], "finding")      # Older

    def test_deduplication(self):
        """Verify alert_id deduplication works."""
        # If for some reason the logic tries to add the same signal twice
        with patch("ui.pipeline_bridge.get_findings_feed") as mock_feed:
            f = {"finding_id": "dup", "title": "Dup", "severity": "High", "created_at": "2026-03-11T10:00:00Z", "source_tool": "X", "intel_priority_score": 0, "known_exploited_match": False, "summary": "X", "type": "v"}
            mock_feed.return_value = [f, f] # Duplicate finding in feed
            
            with patch("ui.pipeline_bridge.session_tracker.get_session_events") as mock_events:
                mock_events.return_value = []
                
                alerts = get_session_alerts(session_id=1)
                self.assertEqual(len(alerts), 1) # Should be deduplicated

if __name__ == "__main__":
    unittest.main()
