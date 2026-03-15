
import unittest
from unittest.mock import MagicMock, patch
import os
import json
import sys

# Add project root to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.discovery_orchestrator import DiscoveryOrchestrator, PhaseBudget

class TestPhase3Degradation(unittest.TestCase):
    def setUp(self):
        self.config = MagicMock()
        self.config.discovery.profile = "standard"
        self.config.discovery.enable_headless = True
        self.collector = MagicMock()
        self.collector.pack_path = "/tmp/test_pack"
        self.budget = MagicMock()
        self.install_gate = MagicMock()
        self.runtime = MagicMock()
        
        self.orchestrator = DiscoveryOrchestrator(
            config=self.config,
            collector=self.collector,
            budget=self.budget,
            install_gate=self.install_gate,
            runtime=self.runtime
        )
        self.orchestrator.target_url = "http://example.com"
        self.orchestrator.target_host = "example.com"
        
        # Mock _save_json and _emit_phase_status to avoid IO
        self.orchestrator._save_json = MagicMock()
        self.orchestrator._emit_phase_status = MagicMock()

    def test_phase3_skip_continues_scan(self):
        """Verify that when headless tool is unavailable, Phase 3 is skipped but scan continues."""
        # 1. Mock install_gate to return False (tool unavailable)
        self.install_gate.ensure_tool.return_value = False
        
        # 2. Run Phase 3
        self.orchestrator._phase3_headless_harvest()
        
        # 3. Check orchestration state
        self.assertIn("phase3", self.orchestrator.phases_completed)
        metrics = self.orchestrator.phase_metrics["phase3"]
        self.assertTrue(metrics["skipped"])
        self.assertEqual(metrics["reason"], "tool_unavailable")
        self.assertEqual(metrics["phase3_status"], "skipped")
        self.assertIn("headless_discovery", metrics["degraded"])
        self.assertEqual(metrics["warning_code"], "HEADLESS_DISCOVERY_UNAVAILABLE")
        
        # 4. Verify _emit_phase_status was called with degraded info
        self.orchestrator._emit_phase_status.assert_called_once()
        args = self.orchestrator._emit_phase_status.call_args[0]
        self.assertEqual(args[0], 3) # Phase 3
        self.assertEqual(args[1], False) # Ran = False
        self.assertEqual(args[2], "TOOL_UNAVAILABLE")
        
        extra = self.orchestrator._emit_phase_status.call_args[0][6]
        self.assertEqual(extra["phase3_status"], "skipped")
        self.assertIn("headless_discovery", extra["degraded_capabilities"])

    def test_phase3_double_failure_continues_scan(self):
        """Verify that when both Playwright and Katana fail, scan continues in degraded state."""
        # 1. Playwright available but fails during execution
        self.install_gate.ensure_tool.side_effect = [True, False] # Playwright True, Katana False
        self.runtime.run_command.side_effect = Exception("Playwright crashed")
        
        # 2. Run Phase 3
        with patch.object(self.orchestrator, '_phase3_katana_fallback', return_value=False):
            self.orchestrator._phase3_headless_harvest()
        
        # 3. Check state
        self.assertIn("phase3", self.orchestrator.phases_completed)
        metrics = self.orchestrator.phase_metrics["phase3"]
        self.assertTrue(metrics["skipped"])
        self.assertEqual(metrics["phase3_status"], "skipped")
        self.assertIn("headless_discovery", metrics["degraded"])

if __name__ == "__main__":
    unittest.main()
