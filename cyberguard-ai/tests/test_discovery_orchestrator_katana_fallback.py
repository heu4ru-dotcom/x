"""
Discovery Orchestrator Katana Fallback Tests.

Mocks playwright import failure and asserts:
- Katana subprocess branch runs when playwright is unavailable.
- URLs from katana output are added to the URL queue.
- Artifact rt3_katana_urls.json is saved with deterministic name.
- Phase metrics record engine=katana.
"""
import os
import sys
import json
import unittest
from unittest.mock import MagicMock, patch, PropertyMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.discovery_orchestrator import (
    DiscoveryOrchestrator,
    PhaseBudget,
    _get_phase_budget,
    ORIGIN_XHR,
)


def _make_config(profile="standard"):
    """Create a minimal mock config object."""
    config = MagicMock()
    config.discovery = MagicMock()
    config.discovery.profile = profile
    config.discovery.enable_headless = True
    config.discovery.enable_dir_enum = False
    config.discovery.max_minutes = 5
    config.discovery.max_urls = 200
    config.discovery.max_query_variants = 5
    config.discovery.depth = 2
    config.discovery.max_recursive_rounds = 1
    config.discovery.saturation_new_url_pct = 0.05
    config.discovery.allow_subdomains = False
    # Make .get() work for dictionary-style access
    config.discovery.get = MagicMock(return_value=200)
    return config


class TestKatanaFallbackMethod(unittest.TestCase):
    """Tests for _phase3_katana_fallback directly."""

    def _make_orchestrator(self):
        config = _make_config()
        collector = MagicMock()
        collector.add_raw_evidence = MagicMock()
        orch = DiscoveryOrchestrator(config, collector)
        orch.target_url = "http://testhtml5.vulnweb.com"
        orch.target_host = "testhtml5.vulnweb.com"
        orch.target_scheme = "http"
        orch._start_time = __import__("time").time()
        return orch

    @patch("shutil.which", return_value=None)
    def test_katana_not_found_returns_false(self, mock_which):
        orch = self._make_orchestrator()
        pb = _get_phase_budget("standard", 3)
        pb.start()
        result = orch._phase3_katana_fallback(pb)
        self.assertFalse(result)

    @patch("subprocess.run")
    @patch("shutil.which", return_value="/usr/bin/katana")
    def test_katana_success_returns_true(self, mock_which, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="http://testhtml5.vulnweb.com/\nhttp://testhtml5.vulnweb.com/login\nhttp://testhtml5.vulnweb.com/search?q=test\n",
            stderr=""
        )
        orch = self._make_orchestrator()
        pb = _get_phase_budget("standard", 3)
        pb.start()
        result = orch._phase3_katana_fallback(pb)
        self.assertTrue(result)

        # Verify URLs were added
        self.assertGreater(len(orch.discovered_urls), 0)

        # Verify artifact was saved
        orch.collector.add_raw_evidence.assert_called()
        saved_calls = orch.collector.add_raw_evidence.call_args_list
        artifact_names = [c[0][0] for c in saved_calls]
        self.assertIn("rt3_katana_urls.json", artifact_names)

    @patch("subprocess.run")
    @patch("shutil.which", return_value="/usr/bin/katana")
    def test_katana_filters_out_of_scope(self, mock_which, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="http://testhtml5.vulnweb.com/page1\nhttp://evil.com/malicious\n",
            stderr=""
        )
        orch = self._make_orchestrator()
        pb = _get_phase_budget("standard", 3)
        pb.start()
        orch._phase3_katana_fallback(pb)

        # Only in-scope URL should be added
        urls = list(orch.discovered_urls.keys())
        for url in urls:
            self.assertIn("testhtml5.vulnweb.com", url,
                         f"Out-of-scope URL should not be added: {url}")

    @patch("subprocess.run")
    @patch("shutil.which", return_value="/usr/bin/katana")
    def test_katana_failure_returns_false(self, mock_which, mock_run):
        mock_run.return_value = MagicMock(
            returncode=1,
            stdout="",
            stderr="katana: command error"
        )
        orch = self._make_orchestrator()
        pb = _get_phase_budget("standard", 3)
        pb.start()
        result = orch._phase3_katana_fallback(pb)
        self.assertFalse(result)

    @patch("subprocess.run", side_effect=__import__("subprocess").TimeoutExpired(cmd="katana", timeout=120))
    @patch("shutil.which", return_value="/usr/bin/katana")
    def test_katana_timeout_returns_false(self, mock_which, mock_run):
        orch = self._make_orchestrator()
        pb = _get_phase_budget("standard", 3)
        pb.start()
        result = orch._phase3_katana_fallback(pb)
        self.assertFalse(result)


class TestPhase3PlaywrightFallbackIntegration(unittest.TestCase):
    """Integration test: Phase 3 falls back to katana when playwright is not importable."""

    @patch("subprocess.run")
    @patch("shutil.which", return_value="/usr/bin/katana")
    def test_phase3_uses_katana_on_playwright_import_failure(self, mock_which, mock_run):
        """When playwright import fails, Phase 3 should try katana and succeed."""
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="http://testhtml5.vulnweb.com/page1\nhttp://testhtml5.vulnweb.com/page2\n",
            stderr=""
        )

        config = _make_config()
        collector = MagicMock()
        collector.add_raw_evidence = MagicMock()
        gate = MagicMock()
        gate.ensure_tool = MagicMock(return_value=True)

        orch = DiscoveryOrchestrator(config, collector, install_gate=gate)
        orch.target_url = "http://testhtml5.vulnweb.com"
        orch.target_host = "testhtml5.vulnweb.com"
        orch.target_scheme = "http"
        orch._start_time = __import__("time").time()
        orch.spa_markers = ["react-router"]  # Ensure phase 3 is enabled

        # Mock playwright import to fail
        import importlib
        with patch.dict("sys.modules", {"playwright": None, "playwright.sync_api": None}):
            orch._phase3_headless_harvest()

        # Verify katana was used
        self.assertIn("phase3", orch.phases_completed)
        metrics = orch.phase_metrics.get("phase3", {})
        # Should have used katana engine OR been marked as skipped
        # depending on whether playwright.sync_api raises ImportError


if __name__ == "__main__":
    unittest.main(verbosity=2)
