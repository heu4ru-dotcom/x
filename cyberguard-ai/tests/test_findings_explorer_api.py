import unittest
from unittest.mock import MagicMock, patch
from ui.pipeline_bridge import get_findings_explorer

class TestFindingsExplorerAPI(unittest.TestCase):

    def test_explorer_canonical_structure_empty(self):
        """Verify explorer returns stable structure even when no sessions exist."""
        with patch("ui.pipeline_bridge.list_recent_summaries") as mock_recent:
            mock_recent.return_value = []
            
            rm = get_findings_explorer()
            
            self.assertIn("session", rm)
            self.assertIn("filters", rm)
            self.assertIn("items", rm)
            self.assertIn("summary", rm)
            self.assertIn("pagination", rm)
            self.assertIsNone(rm["session"])
            self.assertEqual(rm["summary"]["total_items"], 0)

    def test_explorer_filtering(self):
        """Verify findings are filtered correctly by severity and status."""
        mock_session = {"session_id": 1, "pack_id": "pack_1"}
        mock_findings = [
            {"finding_id": "f1", "severity": "critical", "status": "active"},
            {"finding_id": "f2", "severity": "high", "status": "active"},
            {"finding_id": "f3", "severity": "critical", "status": "resolved"}
        ]
        
        with patch("ui.pipeline_bridge.get_canonical_session") as mock_get:
            mock_get.return_value = mock_session
            with patch("ui.pipeline_bridge.session_tracker.is_active") as mock_active:
                mock_active.return_value = True
                with patch("ui.pipeline_bridge.session_tracker.get_session_findings") as mock_find:
                    mock_find.return_value = mock_findings
                    
                    # Filter by critical
                    res = get_findings_explorer(session_id=1, severity="critical")
                    self.assertEqual(len(res["items"]), 2)
                    self.assertEqual(res["summary"]["total_items"], 2)
                    
                    # Filter by critical AND active
                    res = get_findings_explorer(session_id=1, severity="critical", status="active")
                    self.assertEqual(len(res["items"]), 1)
                    self.assertEqual(res["items"][0]["finding_id"], "f1")

    def test_explorer_sorting_severity(self):
        """Verify deterministic sorting by severity (Critical > High)."""
        mock_session = {"session_id": 1}
        mock_findings = [
            {"finding_id": "f1", "severity": "medium", "created_at": "2023-01-01"},
            {"finding_id": "f2", "severity": "critical", "created_at": "2023-01-02"},
            {"finding_id": "f3", "severity": "high", "created_at": "2023-01-03"}
        ]
        
        with patch("ui.pipeline_bridge.get_canonical_session") as mock_get:
            mock_get.return_value = mock_session
            with patch("ui.pipeline_bridge.session_tracker.is_active") as mock_active:
                mock_active.return_value = True
                with patch("ui.pipeline_bridge.session_tracker.get_session_findings") as mock_find:
                    mock_find.return_value = mock_findings
                    
                    # Sort by severity DESC
                    res = get_findings_explorer(session_id=1, sort_by="severity", sort_dir="desc")
                    self.assertEqual(res["items"][0]["severity"], "critical")
                    self.assertEqual(res["items"][1]["severity"], "high")
                    self.assertEqual(res["items"][2]["severity"], "medium")

    def test_explorer_sorting_stability(self):
        """Verify sorting ties are stable using finding_id."""
        mock_session = {"session_id": 1}
        mock_findings = [
            {"finding_id": "f_b", "severity": "high"},
            {"finding_id": "f_a", "severity": "high"}
        ]
        
        with patch("ui.pipeline_bridge.get_canonical_session") as mock_get:
            mock_get.return_value = mock_session
            with patch("ui.pipeline_bridge.session_tracker.is_active") as mock_active:
                mock_active.return_value = True
                with patch("ui.pipeline_bridge.session_tracker.get_session_findings") as mock_find:
                    mock_find.return_value = mock_findings
                    
                    # Both are high, alphabetical finding_id should decide
                    res = get_findings_explorer(session_id=1, sort_by="severity", sort_dir="asc")
                    self.assertEqual(res["items"][0]["finding_id"], "f_a")
                    self.assertEqual(res["items"][1]["finding_id"], "f_b")

    def test_explorer_pagination(self):
        """Verify limit and offset pagination."""
        mock_session = {"session_id": 1}
        mock_findings = [{"finding_id": f"f{i}"} for i in range(10)]
        
        with patch("ui.pipeline_bridge.get_canonical_session") as mock_get:
            mock_get.return_value = mock_session
            with patch("ui.pipeline_bridge.session_tracker.is_active") as mock_active:
                mock_active.return_value = True
                with patch("ui.pipeline_bridge.session_tracker.get_session_findings") as mock_find:
                    mock_find.return_value = mock_findings
                    
                    res = get_findings_explorer(session_id=1, limit=3, offset=2)
                    self.assertEqual(len(res["items"]), 3)
                    self.assertEqual(res["pagination"]["total"], 10)
                    self.assertEqual(res["pagination"]["offset"], 2)

    def test_explorer_graceful_missing_data(self):
        """Verify no crash if finding sources return empty/error."""
        mock_session = {"session_id": 1, "pack_id": "pack_1"}
        
        with patch("ui.pipeline_bridge.get_canonical_session") as mock_get:
            mock_get.return_value = mock_session
            with patch("ui.pipeline_bridge.session_tracker.is_active") as mock_active:
                mock_active.return_value = False # Force DB/Disk
                with patch("storage.database.get_db") as mock_db:
                    mock_db.return_value.get_findings.side_effect = Exception("DB error")
                    with patch("pathlib.Path.exists") as mock_exists:
                        mock_exists.return_value = False # Force disk fail
                        
                        res = get_findings_explorer(session_id=1)
                        self.assertEqual(res["items"], [])
                        self.assertEqual(res["summary"]["total_items"], 0)

if __name__ == "__main__":
    unittest.main()
