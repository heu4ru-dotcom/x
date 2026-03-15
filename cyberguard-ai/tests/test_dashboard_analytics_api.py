import json
import unittest
from unittest.mock import MagicMock, patch
from datetime import datetime, timezone, timedelta
from ui.pipeline_bridge import get_dashboard_trends

class TestDashboardAnalyticsAPI(unittest.TestCase):

    def test_trends_canonical_structure_empty(self):
        """Verify trends returns gap-free daily buckets even when DB is empty."""
        with patch("storage.database.get_db") as mock_db_getter:
            mock_db = MagicMock()
            mock_db_getter.return_value = mock_db
            
            mock_conn = MagicMock()
            mock_db._get_connection.return_value.__enter__.return_value = mock_conn
            
            # Mock empty results for both queries
            mock_conn.execute.return_value.fetchall.return_value = []

            # Request 7 days
            days = 7
            trends = get_dashboard_trends(days=days)
            
            self.assertEqual(len(trends["buckets"]), days)
            self.assertEqual(len(trends["scan_activity"]["started"]), days)
            self.assertEqual(len(trends["findings_activity"]["total"]), days)
            
            # Check gap-free (all 0s)
            self.assertTrue(all(count == 0 for count in trends["scan_activity"]["started"]))
            self.assertTrue(all(count == 0 for count in trends["findings_activity"]["total"]))

    def test_trends_aggregation_logic(self):
        """Verify metrics are correctly placed into the right date buckets."""
        with patch("storage.database.get_db") as mock_db_getter:
            mock_db = MagicMock()
            mock_db_getter.return_value = mock_db
            mock_conn = MagicMock()
            mock_db._get_connection.return_value.__enter__.return_value = mock_conn
            
            today_str = datetime.now(timezone.utc).strftime('%Y-%m-%d')
            
            mock_conn.execute.side_effect = [
                # Mock scan activity (Date, Started, Completed)
                MagicMock(fetchall=lambda: [(today_str, 5, 3)]),
                # Mock findings activity (Date, Total, Critical, High, Exploited, HighIntel)
                MagicMock(fetchall=lambda: [(today_str, 10, 2, 4, 1, 3)])
            ]

            trends = get_dashboard_trends(days=7)
            
            # Check today's bucket (the last one)
            idx = trends["buckets"].index(today_str)
            self.assertEqual(trends["scan_activity"]["started"][idx], 5)
            self.assertEqual(trends["scan_activity"]["completed"][idx], 3)
            self.assertEqual(trends["findings_activity"]["total"][idx], 10)
            self.assertEqual(trends["findings_activity"]["critical"][idx], 2)
            self.assertEqual(trends["risk_signals"]["known_exploited"][idx], 1)
            self.assertEqual(trends["risk_signals"]["high_intel_priority"][idx], 3)

    def test_trends_resilience_to_malformed_db_data(self):
        """Verify trends doesn't crash if DB returns unexpectedly formatted dates."""
        with patch("storage.database.get_db") as mock_db_getter:
            mock_db = MagicMock()
            mock_db_getter.return_value = mock_db
            mock_conn = MagicMock()
            mock_db._get_connection.return_value.__enter__.return_value = mock_conn
            
            mock_conn.execute.return_value.fetchall.return_value = [
                ("invalid-date", 1, 1),
                (None, 2, 2)
            ]

            # Should not crash
            trends = get_dashboard_trends(days=7)
            self.assertEqual(len(trends["buckets"]), 7)

    def test_stable_structure_repeated_polling(self):
        """Verify repeated calls return the same deterministic structure."""
        with patch("storage.database.get_db") as mock_db_getter:
            mock_db = MagicMock()
            mock_db_getter.return_value = mock_db
            mock_conn = MagicMock()
            mock_db._get_connection.return_value.__enter__.return_value = mock_conn
            mock_conn.execute.return_value.fetchall.return_value = []

            t1 = get_dashboard_trends(days=7)
            t2 = get_dashboard_trends(days=7)
            
            self.assertEqual(t1["buckets"], t2["buckets"])
            self.assertEqual(len(t1["scan_activity"]["started"]), len(t2["scan_activity"]["started"]))

if __name__ == "__main__":
    unittest.main()
