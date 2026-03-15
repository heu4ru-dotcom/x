import json
import unittest
from unittest.mock import MagicMock, patch
from ui.pipeline_bridge import get_dashboard_overview, session_tracker

class TestDashboardOverviewAPI(unittest.TestCase):
    def setUp(self):
        # Clear tracker before each test
        session_tracker._active_sessions.clear()
        session_tracker._event_buffers.clear()

    def test_overview_canonical_structure_empty(self):
        """Verify overview returns stable structure even when no scans exist."""
        with patch("storage.database.get_db") as mock_db_getter:
            mock_db = MagicMock()
            mock_db_getter.return_value = mock_db
            mock_db.get_stats.return_value = {"total_findings": 0, "completed_scans": 0}
            
            # Mock DB connection for raw SQL
            mock_conn = MagicMock()
            mock_db._get_connection.return_value.__enter__.return_value = mock_conn
            mock_conn.execute.return_value.fetchall.return_value = []
            mock_conn.execute.return_value.fetchone.return_value = (0, 0)

            overview = get_dashboard_overview()
            
            self.assertIn("active_scans", overview)
            self.assertIn("recent_scans", overview)
            self.assertIn("stats", overview)
            self.assertIn("severity_distribution", overview)
            self.assertIn("alerts_summary", overview)
            self.assertIn("intel_summary", overview)
            
            self.assertEqual(overview["stats"]["total_active"], 0)
            self.assertEqual(overview["severity_distribution"]["critical"], 0)

    def test_active_recent_deduplication(self):
        """Verify active scans are not duplicated in the recent list."""
        # Add one active session
        session_tracker._active_sessions[1] = {"session_id": 1, "status": "running"}
        
        with patch("storage.database.get_db") as mock_db_getter:
            mock_db = MagicMock()
            mock_db_getter.return_value = mock_db
            mock_db.get_stats.return_value = {}
            
            # Mock list_recent_summaries to return nothing (simulating active-only)
            with patch("ui.pipeline_bridge.list_recent_summaries") as mock_recent:
                mock_recent.return_value = []
                
                with patch("ui.pipeline_bridge.list_active_summaries") as mock_active:
                    mock_active.return_value = [{"session_id": 1, "target": "example.com"}]
                    
                    overview = get_dashboard_overview()
                    self.assertEqual(len(overview["active_scans"]), 1)
                    self.assertEqual(len(overview["recent_scans"]), 0)
                    # Verify list_recent_summaries was called with active_ids=[1]
                    mock_recent.assert_called_with(limit=5, active_ids=[1])

    def test_severity_aggregation_logic(self):
        """Verify severity distribution is pulled from DB correctly."""
        with patch("storage.database.get_db") as mock_db_getter:
            mock_db = MagicMock()
            mock_db_getter.return_value = mock_db
            mock_db.get_stats.return_value = {"total_findings": 10}
            
            # Mock DB connection for severity counts
            mock_conn = MagicMock()
            mock_db._get_connection.return_value.__enter__.return_value = mock_conn
            
            mock_conn.execute.side_effect = [
                # Mock result for severity counts (tuples)
                MagicMock(fetchall=lambda: [
                    ("Critical", 2),
                    ("High", 3)
                ]),
                # Mock result for intel signals (tuple)
                MagicMock(fetchone=lambda: (1, 1))
            ]

            overview = get_dashboard_overview()
            self.assertEqual(overview["severity_distribution"]["critical"], 2)
            self.assertEqual(overview["severity_distribution"]["high"], 3)
            self.assertEqual(overview["stats"]["total_known_exploited"], 1)

    def test_alerts_harvesting_deduplication(self):
        """Verify alerts are harvested and deduplicated across sessions."""
        with patch("ui.pipeline_bridge.list_active_summaries") as mock_active:
            mock_active.return_value = [{"session_id": 1}]
            
            with patch("ui.pipeline_bridge.get_session_alerts") as mock_alerts:
                # Same alert found in both calls (hypothetically)
                alert = {"alert_id": "a1", "ts": "2026-03-11T14:00:00Z", "type": "f"}
                mock_alerts.return_value = [alert]
                
                with patch("storage.database.get_db") as mock_db_getter:
                    overview = get_dashboard_overview()
                    self.assertEqual(len(overview["alerts_summary"]), 1) # deduplicated

    def test_resilience_to_errors(self):
        """Verify the overview doesn't crash if DB fails."""
        with patch("storage.database.get_db") as mock_db_getter:
            mock_db_getter.side_effect = Exception("DB Outage")
            
            overview = get_dashboard_overview()
            self.assertEqual(overview["stats"]["total_findings"], 0) # Default
            self.assertEqual(overview["active_scans"], [])

if __name__ == "__main__":
    unittest.main()
