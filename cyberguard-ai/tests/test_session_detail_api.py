import unittest
from unittest.mock import MagicMock, patch
from ui.pipeline_bridge import get_session_detail

class TestSessionDetailAPI(unittest.TestCase):

    def test_session_detail_canonical_structure_invalid_sid(self):
        """Verify endpoint returns empty for invalid session_id."""
        with patch("ui.pipeline_bridge.get_canonical_session") as mock_get:
            mock_get.return_value = None
            
            res = get_session_detail(999)
            self.assertEqual(res, {})

    def test_session_detail_active_scan(self):
        """Verify detail payload for an active scan with progress."""
        mock_session = {
            "session_id": 1,
            "scan_id": 101,
            "pack_id": "pack_1",
            "target": "example.com",
            "status": "active",
            "updated_at": "2023-01-01T12:00:00Z"
        }
        mock_active_state = {
            "current_phase": "scanner",
            "progress": 45,
            "updated_at": "2023-01-01T12:05:00Z"
        }
        mock_events = [{"ts": "...", "type": "INFO", "message": "Event 1"}]
        mock_explorer = {
            "summary": {
                "total_items": 10,
                "critical_count": 1,
                "high_count": 2,
                "validator_ready_count": 3,
                "known_exploited_count": 1
            }
        }
        mock_risk_map = {
            "summary": {"total_nodes": 5, "total_edges": 4}
        }
        
        with patch("ui.pipeline_bridge.get_canonical_session") as mock_gen:
            mock_gen.return_value = mock_session
            with patch("ui.pipeline_bridge.session_tracker.is_active") as mock_is_act:
                mock_is_act.return_value = True
                with patch("ui.pipeline_bridge.session_tracker.get_active_session") as mock_get_act:
                    mock_get_act.return_value = mock_active_state
                    with patch("ui.pipeline_bridge.session_tracker.get_session_events") as mock_ev:
                        mock_ev.return_value = mock_events
                        with patch("ui.pipeline_bridge.get_findings_explorer") as mock_exp:
                            mock_exp.return_value = mock_explorer
                            with patch("ui.pipeline_bridge.get_risk_map") as mock_rm:
                                mock_rm.return_value = mock_risk_map
                                
                                res = get_session_detail(1)
                                
                                self.assertEqual(res["session"]["session_id"], 1)
                                self.assertEqual(res["progress"]["current_phase"], "scanner")
                                self.assertEqual(res["progress"]["progress"], 45)
                                self.assertEqual(res["findings_summary"]["total_items"], 10)
                                self.assertEqual(res["intel_summary"]["total_known_exploited"], 1)
                                self.assertEqual(res["risk_map_summary"]["total_nodes"], 5)

    def test_session_detail_completed_scan(self):
        """Verify detail payload for a completed scan with disk recovery."""
        mock_session = {
            "session_id": 2,
            "status": "completed",
            "target": "site.com"
        }
        # No active state
        with patch("ui.pipeline_bridge.get_canonical_session") as mock_gen:
            mock_gen.return_value = mock_session
            with patch("ui.pipeline_bridge.session_tracker.is_active") as mock_is_act:
                mock_is_act.return_value = False
                with patch("ui.pipeline_bridge.session_tracker.get_session_events") as mock_ev:
                    mock_ev.return_value = []
                    with patch("ui.pipeline_bridge.get_findings_explorer") as mock_exp:
                        mock_exp.return_value = {"summary": {"total_items": 5, "critical_count": 0, "high_count": 0, "validator_ready_count": 0, "known_exploited_count": 0}}
                        with patch("ui.pipeline_bridge.get_risk_map") as mock_rm:
                            mock_rm.return_value = {"summary": {"total_nodes": 10, "total_edges": 12}}
                            
                            res = get_session_detail(2)
                            
                            self.assertEqual(res["progress"]["current_phase"], "done")
                            self.assertEqual(res["progress"]["progress"], 100)
                            self.assertEqual(res["findings_summary"]["total_items"], 5)

    def test_session_detail_graceful_missing_data(self):
        """Verify failure in sub-helpers doesn't break the detail endpoint."""
        mock_session = {"session_id": 1, "status": "active"}
        
        with patch("ui.pipeline_bridge.get_canonical_session") as mock_gen:
            mock_gen.return_value = mock_session
            with patch("ui.pipeline_bridge.session_tracker.is_active") as mock_is_act:
                mock_is_act.return_value = True
                with patch("ui.pipeline_bridge.session_tracker.get_active_session") as mock_get_act:
                    mock_get_act.return_value = None
                    with patch("ui.pipeline_bridge.session_tracker.get_session_events") as mock_ev:
                        mock_ev.return_value = []
                        with patch("ui.pipeline_bridge.get_findings_explorer") as mock_exp:
                            mock_exp.side_effect = Exception("Explorer fail")
                            with patch("ui.pipeline_bridge.get_risk_map") as mock_rm:
                                mock_rm.side_effect = Exception("Risk map fail")
                                
                                res = get_session_detail(1)
                                
                                # Should still return basic info and empty summaries
                                self.assertEqual(res["session"]["session_id"], 1)
                                self.assertEqual(res["findings_summary"]["total_items"], 0)
                                self.assertEqual(res["risk_map_summary"]["total_nodes"], 0)

if __name__ == "__main__":
    unittest.main()
