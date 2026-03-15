import json
import os
import unittest
from unittest.mock import MagicMock, patch
from ui.pipeline_bridge import get_risk_map, settings

class TestRiskMapAPI(unittest.TestCase):

    def test_risk_map_canonical_structure_empty(self):
        """Verify risk-map returns stable structure even when no sessions exist."""
        with patch("ui.pipeline_bridge.list_recent_summaries") as mock_recent:
            mock_recent.return_value = []
            with patch("ui.pipeline_bridge.list_active_summaries") as mock_active:
                mock_active.return_value = []
                
                rm = get_risk_map()
                
                self.assertIn("session", rm)
                self.assertIn("nodes", rm)
                self.assertIn("edges", rm)
                self.assertIn("summary", rm)
                self.assertIsNone(rm["session"])
                self.assertEqual(rm["summary"]["total_nodes"], 0)

    def test_latest_scan_fallback_logic(self):
        """Verify latest completed scan is used if session_id is omitted."""
        mock_session = {
            "session_id": 123,
            "scan_id": 456,
            "pack_id": "pack_123",
            "status": "completed",
            "target": "example.com",
            "findings_count": 5
        }
        with patch("ui.pipeline_bridge.list_recent_summaries") as mock_recent:
            mock_recent.return_value = [mock_session]
            
            rm = get_risk_map()
            self.assertEqual(rm["session"]["session_id"], 123)
            self.assertEqual(rm["summary"]["total_findings"], 5)

    def test_missing_artifact_graceful_degradation(self):
        """Verify risk-map doesn't crash if attack_surface_graph.json is missing."""
        mock_session = {
            "session_id": 1,
            "pack_id": "missing_pack",
            "status": "completed"
        }
        with patch("ui.pipeline_bridge.get_canonical_session") as mock_get:
            mock_get.return_value = mock_session
            
            # Ensure path doesn't exist
            with patch("pathlib.Path.exists") as mock_exists:
                mock_exists.return_value = False
                
                rm = get_risk_map(session_id=1)
                self.assertEqual(rm["nodes"], [])
                self.assertEqual(rm["summary"]["total_nodes"], 0)

    def test_malformed_json_resilience(self):
        """Verify risk-map handles malformed JSON artifacts safely."""
        mock_session = {
            "session_id": 1,
            "pack_id": "malformed_pack",
            "status": "completed"
        }
        with patch("ui.pipeline_bridge.get_canonical_session") as mock_get:
            mock_get.return_value = mock_session
            
            with patch("pathlib.Path.exists") as mock_exists:
                mock_exists.return_value = True
                with patch("builtins.open", unittest.mock.mock_open(read_data="invalid json")):
                    rm = get_risk_map(session_id=1)
                    self.assertEqual(rm["nodes"], [])

    def test_enrichment_counts(self):
        """Verify finding_count bubble-up logic."""
        mock_session = {
            "session_id": 1,
            "pack_id": "test_pack",
            "status": "completed"
        }
        graph_data = {
            "nodes": [
                {"node_id": "host_1", "node_type": "host", "label": "Host 1"},
                {"node_id": "vuln_1", "node_type": "vulnerability", "label": "Vuln 1", "properties": {"severity": "critical"}}
            ],
            "edges": [
                {"source_id": "host_1", "target_id": "vuln_1", "edge_type": "HAS_VULNERABILITY"}
            ]
        }
        
        with patch("ui.pipeline_bridge.get_canonical_session") as mock_get:
            mock_get.return_value = mock_session
            with patch("pathlib.Path.exists") as mock_exists:
                mock_exists.return_value = True
                with patch("builtins.open", unittest.mock.mock_open(read_data=json.dumps(graph_data))):
                    rm = get_risk_map(session_id=1)
                    
                    # Find host node
                    host_node = next(n for n in rm["nodes"] if n["id"] == "host_1")
                    self.assertEqual(host_node["finding_count"], 1)
                    self.assertEqual(host_node["alert_count"], 1) # severity critical counts as alert
                    self.assertEqual(host_node["severity_hint"], "critical")

if __name__ == "__main__":
    unittest.main()
