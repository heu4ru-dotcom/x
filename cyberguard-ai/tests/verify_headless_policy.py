import unittest
from unittest.mock import MagicMock, patch
from core.discovery_orchestrator import DiscoveryOrchestrator

class TestHeadlessPolicy(unittest.TestCase):
    def setUp(self):
        self.config = MagicMock()
        self.config.discovery.profile = "standard"
        self.config.discovery.enable_headless = False
        self.config.discovery.max_recursive_rounds = 1
        
        self.collector = MagicMock()
        self.collector.pack_path = "/tmp/test_pack"
        
        self.orchestrator = DiscoveryOrchestrator(self.config, self.collector)

    def test_adaptive_strategy_respects_config(self):
        """Verify that adaptive strategy cannot override enable_headless=False."""
        # Simulate detection of React (which normally forces headless)
        self.orchestrator.fingerprint = {"technologies": ["React"]}
        
        self.orchestrator._build_adaptive_strategy()
        
        # Check internal state matches intent but respects policy
        self.assertTrue(self.orchestrator.headless_requested_by_strategy)
        self.assertFalse(self.orchestrator.headless_allowed_by_config)
        self.assertFalse(self.config.discovery.enable_headless, "Config was mutated at runtime!")

    def test_phase3_skips_when_disabled(self):
        """Verify that Phase 3 skips immediately if headless is disabled."""
        self.orchestrator.headless_allowed_by_config = False
        
        with patch('core.discovery_orchestrator.logger') as mock_logger:
            self.orchestrator._phase3_headless_harvest()
            
            # Check for policy enforcement log
            mock_logger.info.assert_any_call("PHASE3: Headless harvest skipped because enable_headless=false in config (Policy Enforcement)")
            self.assertEqual(self.orchestrator._phase_stop_reasons["phase3"], "SKIPPED_BY_POLICY")

    def test_katana_fallback_skips_when_disabled(self):
        """Verify that Katana fallback also respects the headless policy."""
        self.orchestrator.headless_allowed_by_config = False
        
        with patch('core.discovery_orchestrator.logger') as mock_logger:
            result = self.orchestrator._phase3_katana_fallback(MagicMock())
            
            self.assertFalse(result)
            mock_logger.info.assert_any_call("Phase 3 katana fallback: skipped because enable_headless=false (Policy Enforcement)")

if __name__ == "__main__":
    unittest.main()
